// A194: reading the breach verdict at login through a wrong password, in the answer or its timing.
//
// With `password.breachCheckAtLogin` on, a login can check its password
// against the breach list. If a wrong password were checked too, a caller
// could try a candidate password against any account and learn from the
// answer, its store round trips or its delay whether the candidate is on a
// breach list, and the check would run (and mail the owner) for passwords the
// account never had.
//
// Stopped by: flows/login.ts (the check starts as the last step of a login
//   that answers with a session or a challenge: a wrong password, an unknown
//   address, an account the lockout or a hook refuses never reach it),
//   flows/breach-at-login.ts (the check's task waits for the next macrotask
//   before it asks anything, so even with an instant verdict (a warm cache,
//   an in-process checker) a correct password's answer and its store calls
//   are done before the verdict's marker, audit row, hooks or mail start).
// Learn: Passwords (/auth/learn/passwords/); core attacks A088, A195, A196
import { describe, expect, it, vi } from 'vitest';

import { pwnedPasswords, type BreachVerdict } from '../../src/password/breach';
import { plainHasher } from '../../src/testing';
import { countingHasher, EMAIL, meta, PASSWORD, recordStoreCalls, setup } from './support';

// SHA-1 of PASSWORD ('correct horse battery'): 98DEC | C62ECE399A22ED30D490EF333BE7FDE7385
const PASSWORD_SUFFIX = 'C62ECE399A22ED30D490EF333BE7FDE7385';
const WRONG_LISTED = 'password password';
const WRONG_UNLISTED = 'not on any list, surely 7f3a';

/** An app checking at login, whose range API lists PASSWORD when `listed`, answering only when released. */
async function app(listed: boolean) {
  const releases: (() => void)[] = [];
  // Clean while the account registers, so it can hold PASSWORD.
  let listing = false;

  const fetch = vi.fn(
    (_url: string | URL | Request) =>
      new Promise<Response>((resolve) => {
        releases.push(() => resolve(new Response(listing ? `${PASSWORD_SUFFIX}:12` : '')));
      }),
  );

  const counting = countingHasher(plainHasher());

  const env = setup({
    password: {
      hasher: counting.hasher,
      breachCheck: pwnedPasswords({
        fetch: fetch as unknown as typeof globalThis.fetch,
        cache: false,
      }),
      breachCheckAtLogin: true,
    },
  });

  // Registered with the check passing, so the account holds PASSWORD.
  const registering = env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

  await vi.waitFor(() => expect(releases).toHaveLength(1));
  releases.shift()?.();
  await registering;
  await env.auth.flush();
  fetch.mockClear();
  listing = listed;

  const recorder = recordStoreCalls(env.stores);

  async function login(password: string) {
    recorder.calls.length = 0;
    counting.verified.length = 0;

    const answer = await env.auth.login({ email: EMAIL, password, meta: meta() });

    return { answer, calls: [...recorder.calls], verifies: [...counting.verified] };
  }

  return { ...env, fetch, releases, login };
}

/** An answer with its random parts (tokens, ids, cookies) replaced by their shape. */
function shape(value: unknown): unknown {
  return JSON.parse(
    JSON.stringify(value, (_key, field: unknown) =>
      typeof field === 'string' ? `string(${field.length > 0})` : field,
    ),
  ) as unknown;
}

describe('A194: reading the breach verdict through a wrong password', () => {
  it('never checks a wrong password, listed or not, and answers both the same way', async () => {
    const env = await app(true);
    const listed = await env.login(WRONG_LISTED);
    const unlisted = await env.login(WRONG_UNLISTED);

    await env.auth.flush();

    expect(env.fetch).not.toHaveBeenCalled();
    expect(listed.answer).toEqual(unlisted.answer);
    expect(listed.answer).toMatchObject({ ok: false, code: 'invalid_credentials' });
    expect(listed.calls).toEqual(unlisted.calls);
    expect(listed.verifies).toHaveLength(1);
    expect(unlisted.verifies).toHaveLength(1);
    expect(env.mailer.sent.map((m) => m.type)).not.toContain('password-breached');
  });

  it('gives a correct password the same answer and store calls whether it is listed or not', async () => {
    const breached = await app(true);
    const clean = await app(false);

    const a = await breached.login(PASSWORD);
    const b = await clean.login(PASSWORD);

    // Answered before the range API was even asked: the verdict cannot be in it.
    expect(breached.fetch).not.toHaveBeenCalled();
    expect(clean.fetch).not.toHaveBeenCalled();
    expect(a.answer.ok && b.answer.ok).toBe(true);
    expect(shape(a.answer)).toEqual(shape(b.answer));
    expect(a.calls).toEqual(b.calls);

    await vi.waitFor(() => expect(breached.releases).toHaveLength(1));
    await vi.waitFor(() => expect(clean.releases).toHaveLength(1));
    breached.releases.shift()?.();
    clean.releases.shift()?.();
    await breached.auth.flush();
    await clean.auth.flush();

    expect(breached.mailer.sent.map((m) => m.type)).toContain('password-breached');
    expect(clean.mailer.sent.map((m) => m.type)).not.toContain('password-breached');
  });

  it('finishes the answer and its store calls before an instant verdict does anything', async () => {
    for (const verdict of ['breached', 'clean'] as const) {
      const check = vi.fn(async (_password: string): Promise<BreachVerdict> => 'clean');

      const env = setup({
        password: { hasher: plainHasher(), breachCheck: check, breachCheckAtLogin: true },
      });

      await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
      await env.auth.flush();

      // An in-process checker, as fast as a warm cache.
      check.mockClear();
      check.mockImplementation(async () => verdict);

      const recorder = recordStoreCalls(env.stores);
      const rows = env.audit.events.length;
      const answer = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
      const answered = [...recorder.calls];

      expect(answer.ok).toBe(true);
      expect(check).not.toHaveBeenCalled();

      expect(env.audit.events.slice(rows).map((e) => e.type)).not.toContain(
        'password.breached_at_login',
      );

      await env.auth.flush();

      expect(check).toHaveBeenCalledTimes(1);
      expect(recorder.calls.slice(0, answered.length)).toEqual(answered);
      // The marker is written after the answer, never inside it.
      expect(recorder.calls.length - answered.length).toBe(verdict === 'breached' ? 1 : 0);
    }
  });

  it('answers the same way with a warm range cache, listed or not', async () => {
    const answers: string[] = [];

    for (const listed of [true, false]) {
      const fetch = vi.fn(async () => new Response(listed ? `${PASSWORD_SUFFIX}:12` : ''));
      const checker = pwnedPasswords({ fetch });
      let open = false;

      const env = setup({
        password: {
          hasher: plainHasher(),
          // Clean for the sign-up, so the account can hold PASSWORD.
          breachCheck: async (password, options) => (open ? checker(password, options) : 'clean'),
          breachCheckAtLogin: true,
        },
      });

      await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
      await env.auth.flush();
      open = true;

      // The first login warms the cache.
      await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
      await env.auth.flush();

      const recorder = recordStoreCalls(env.stores);
      const answer = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

      answers.push(JSON.stringify([shape(answer), recorder.calls]));
      await env.auth.flush();

      expect(fetch).toHaveBeenCalledTimes(1);
    }

    expect(answers[0]).toEqual(answers[1]);
  });

  it('never checks the correct password of a locked account or one a hook refused', async () => {
    const env = await app(true);

    for (let i = 0; i < 12; i++) await env.login(WRONG_LISTED);

    expect((await env.login(PASSWORD)).answer.ok).toBe(false);

    const check = vi.fn(async () => 'breached' as const);

    const refusedWithCheck = setup({
      password: { hasher: plainHasher(), breachCheck: check, breachCheckAtLogin: true },
      hooks: { beforeSessionCreate: () => ({ refuse: true, code: 'forbidden', reason: 'banned' }) },
    });

    await refusedWithCheck.stores.users.create({
      email: EMAIL as never,
      passwordHash: await plainHasher().hash(PASSWORD),
    });

    const answer = await refusedWithCheck.auth.login({
      email: EMAIL,
      password: PASSWORD,
      meta: meta(),
    });

    await refusedWithCheck.auth.flush();
    await env.auth.flush();

    expect(answer.ok).toBe(false);
    expect(check).not.toHaveBeenCalled();
    expect(env.fetch).not.toHaveBeenCalled();
  });
});
