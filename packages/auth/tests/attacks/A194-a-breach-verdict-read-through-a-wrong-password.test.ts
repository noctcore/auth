// A194: reading the breach verdict at login through a wrong password, in the answer or its timing.
//
// With `password.breachCheckAtLogin` on, a login can check its password
// against the breach list. If a wrong password were checked too, a caller
// could try a candidate password against any account and learn from the
// answer, its store round trips or its delay whether the candidate is on a
// breach list, and the check would run (and mail the owner) for passwords the
// account never had.
//
// Stopped by: flows/login.ts (the check starts only in `credit`, where a
//   correct password no hook refused is counted: a wrong password, an unknown
//   address, a locked or refused account never reach it),
//   flows/breach-at-login.ts (the check runs off the response path, so even a
//   correct password's answer, store calls and timing are the same whatever
//   the verdict).
// Learn: Passwords (/auth/learn/passwords/); core attacks A088, A195, A196
import { describe, expect, it, vi } from 'vitest';

import { pwnedPasswords } from '../../src/password/breach';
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

    // Answered while the range API has not answered yet: the verdict cannot be in it.
    expect(breached.releases).toHaveLength(1);
    expect(clean.releases).toHaveLength(1);
    expect(a.answer.ok && b.answer.ok).toBe(true);
    expect(shape(a.answer)).toEqual(shape(b.answer));
    expect(a.calls).toEqual(b.calls);

    breached.releases.shift()?.();
    clean.releases.shift()?.();
    await breached.auth.flush();
    await clean.auth.flush();

    expect(breached.mailer.sent.map((m) => m.type)).toContain('password-breached');
    expect(clean.mailer.sent.map((m) => m.type)).not.toContain('password-breached');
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
