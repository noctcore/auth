// A196: blocking or slowing every sign-in by taking down, or holding open, the breach range API.
//
// With `password.breachCheckAtLogin` on, every correct password asks a third
// party. If the sign-in waited for that answer, whoever can slow the range API
// (or the network path to it) would add its timeout to every sign-in, and a
// check that failed closed would lock every user out.
//
// Stopped by: flows/breach-at-login.ts (the check runs as a background task
//   after the password is credited: the answer never waits for it; a task the
//   `background.maxPending` cap drops is logged and the sign-in goes ahead
//   unchecked), core/auth-core.ts (an `unavailable` verdict is logged,
//   counted and audited, and refuses nothing).
// Learn: Passwords (/auth/learn/passwords/); core attacks A194
import { describe, expect, it, vi } from 'vitest';

import { pwnedPasswords } from '../../src/password/breach';
import { plainHasher } from '../../src/testing';
import { EMAIL, hangMailer, meta, onFakeClock, PASSWORD, setup } from './support';

/** An app checking at login through `fetch`, with the account registered while the API answered clean. */
async function app(
  fetch: (url: string | URL | Request) => Promise<Response>,
  overrides: Parameters<typeof setup>[0] = {},
) {
  let api: (url: string | URL | Request) => Promise<Response> = async () => new Response('');
  const logger = { warn: vi.fn(), error: vi.fn() };

  const env = setup({
    password: {
      hasher: plainHasher(),
      breachCheck: pwnedPasswords({ fetch: (url) => api(url), cache: false }),
      breachCheckAtLogin: true,
    },
    logger,
    ...overrides,
  });

  await env.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
  await env.auth.flush();
  api = fetch;

  return { ...env, logger };
}

describe('A196: blocking sign-in through a range API outage', () => {
  it('signs in at once while the range API never answers', async () => {
    const hung = vi.fn(() => new Promise<Response>(() => undefined));
    const env = await app(hung);

    const answer = await onFakeClock(() =>
      env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() }),
    );

    expect(answer).not.toBe('held up');
    expect(answer !== 'held up' && answer.ok && answer.value.kind).toBe('session');
    expect(hung).toHaveBeenCalledTimes(1);
  });

  it('signs in when the range API fails, and records the outage', async () => {
    const env = await app(async () => {
      throw new TypeError('fetch failed');
    });

    const answer = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await env.auth.flush();

    expect(answer.ok).toBe(true);

    expect(env.audit.events.filter((e) => e.type === 'password.breach_check_unavailable')).toEqual([
      {
        type: 'password.breach_check_unavailable',
        userId: 'user_1',
        data: { accepted: true, at: 'login' },
        meta: meta(),
      },
    ]);
  });

  it('signs in when the background cap is full, dropping the check with a log line', async () => {
    const fetch = vi.fn(async () => new Response(''));
    const env = await app(fetch, { background: { maxPending: 1 } });

    // A hung mail holds the only slot.
    hangMailer(env.mailer);
    await env.auth.requestPasswordReset({ email: EMAIL, meta: meta() });

    const answer = await env.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(answer.ok).toBe(true);
    expect(fetch).not.toHaveBeenCalled();

    expect(env.logger.error).toHaveBeenCalledWith(
      'Background task dropped: breach check at login',
      {
        userId: 'user_1',
        pending: 1,
      },
    );
  });
});
