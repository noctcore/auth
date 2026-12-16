// A plain JavaScript caller can hand a plugin method something that is not a
// session object at all. The methods that read their session through
// `requireActingSession` before they read anything off it answer that as a
// session that is not live, instead of throwing a TypeError.
import { describe, expect, it } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';
import { meta } from './setup';
import { oauthApp } from '../oauth/setup';
import { twoFactorApp } from '../two-factor/setup';

const NOT_LIVE = { ok: false, code: 'session_expired', reason: 'session_not_active' };

/** Each method, called with `session` in place of a session object. */
async function methods(session: never) {
  const keys = apiKeyApp();
  const links = await oauthApp();
  const factors = twoFactorApp();

  const key = {
    session,
    name: 'ci',
    scopes: ['repo:read'],
    expiresIn: '30d' as const,
    meta: meta(),
  };

  return {
    'apiKeys.create': () => keys.auth.apiKeys.create(key),
    'apiKeys.authorizeCreation': () => keys.auth.apiKeys.authorizeCreation(key),
    'oauth.authorizeLink': () =>
      links.auth.oauth.authorizeLink({ session, provider: 'acme', meta: meta() }),
    'oauth.unlink': () => links.auth.oauth.unlink({ session, provider: 'acme', meta: meta() }),
    'twoFactor.enroll': () => factors.auth.twoFactor.enroll({ session, meta: meta() }),
    'twoFactor.confirmEnrollment': () =>
      factors.auth.twoFactor.confirmEnrollment({ session, code: '000000', meta: meta() }),
    'twoFactor.stepUp': () =>
      factors.auth.twoFactor.stepUp({
        session,
        proof: { kind: 'totp', code: '000000' },
        meta: meta(),
      }),
    'twoFactor.requireStepUp': () => factors.auth.twoFactor.requireStepUp(session),
    'twoFactor.status': () => factors.auth.twoFactor.status(session),
    'twoFactor.revokeTrustedDevices': () =>
      factors.auth.twoFactor.revokeTrustedDevices({ session, meta: meta() }),
  };
}

describe('a plugin method given a value that is not a session object', () => {
  it.each([
    ['null', null],
    ['a string', 'a-session-id'],
  ])('answers session_expired for %s', async (_, value) => {
    const calls = await methods(value as never);
    const answers: Record<string, unknown> = {};

    for (const [name, call] of Object.entries(calls)) answers[name] = await call();

    expect(answers).toEqual(Object.fromEntries(Object.keys(calls).map((name) => [name, NOT_LIVE])));
  });

  it.each([
    ['null', null],
    ['a string', 'a-session-id'],
    ['an object without a user id', { id: 'x' }],
    ['an object with a non-string user id', { id: 'x', userId: 1 }],
  ])(
    'answers an unknown provider for %s on oauth.authorizeLink, without throwing or naming a user',
    async (_, value) => {
      const links = await oauthApp();

      await expect(
        links.auth.oauth.authorizeLink({ session: value as never, provider: 'nope', meta: meta() }),
      ).resolves.toMatchObject({ ok: false, code: 'oauth_failed', reason: 'unknown_provider' });

      const row = links.audit.events.at(-1);

      expect(row).toMatchObject({ type: 'oauth.failed', reason: 'unknown_provider' });
      expect(row).not.toHaveProperty('userId');
    },
  );
});
