// A plain JavaScript caller can hand a plugin method something that is not a
// session object at all. The methods that read their session through
// `requireActingSession` before they read anything off it answer that as a
// session that is not live, instead of throwing a TypeError.
import { describe, expect, it } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { invitationApp } from '../invitations/setup';
import { membershipApp } from '../membership/setup';
import { meta } from './setup';
import { oauthApp } from '../oauth/setup';
import { twoFactorApp } from '../two-factor/setup';

const NOT_LIVE = { ok: false, code: 'session_expired', reason: 'session_not_active' };

/** Each method, called with `session` in place of a session object. */
async function methods(session: never) {
  const keys = apiKeyApp();
  const links = await oauthApp();
  const factors = twoFactorApp();
  const invites = invitationApp();
  const members = membershipApp();
  const device = deviceApp();
  const target = { session, scope: 'org_1', meta: meta() };

  const key = {
    session,
    name: 'ci',
    scopes: ['repo:read'],
    expiresIn: '30d' as const,
    meta: meta(),
  };

  const audits = [keys, links, factors, invites, members, device].map((app) => app.audit);

  const calls = {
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
    'twoFactor.disable': () => factors.auth.twoFactor.disable({ session, meta: meta() }),
    'twoFactor.regenerateRecoveryCodes': () =>
      factors.auth.twoFactor.regenerateRecoveryCodes({ session, meta: meta() }),
    'oauth.accounts': () => links.auth.oauth.accounts(session),
    'apiKeys.list': () => keys.auth.apiKeys.list({ session, meta: meta() }),
    'apiKeys.revoke': () => keys.auth.apiKeys.revoke({ session, id: 'key_1', meta: meta() }),
    'apiKeys.revokeAll': () => keys.auth.apiKeys.revokeAll({ session, meta: meta() }),
    'deviceCode.approve': () =>
      device.auth.deviceCode.approve({
        session,
        userCode: 'ABCD-EFGH',
        startedOnMyDevice: true,
        meta: meta(),
      }),
    'deviceCode.deny': () =>
      device.auth.deviceCode.deny({ session, userCode: 'ABCD-EFGH', meta: meta() }),
    'oauth.providerTokens': () => links.auth.oauth.providerTokens({ session, provider: 'acme' }),
    'invitations.create': () =>
      invites.auth.invitations.create({
        ...target,
        email: 'new@example.com',
        payload: { role: 'member' },
      }),
    'invitations.list': () => invites.auth.invitations.list(target),
    'invitations.revoke': () => invites.auth.invitations.revoke({ ...target, id: 'inv_1' }),
    'membership.add': () =>
      members.auth.membership.add({ ...target, userId: 'user_2', role: 'member' }),
    'membership.changeRole': () =>
      members.auth.membership.changeRole({ ...target, userId: 'user_2', role: 'admin' }),
    'membership.remove': () => members.auth.membership.remove({ ...target, userId: 'user_2' }),
  };

  return { calls, audits };
}

describe('a plugin method given a value that is not a session object', () => {
  it.each([
    ['null', null],
    ['a string', 'a-session-id'],
    ['an object without a user id', { id: 'x' }],
    ['an object with a non-string user id', { id: 'x', userId: 1 }],
    ['an object without an id', { userId: 'u' }],
  ])('answers session_expired for %s', async (_, value) => {
    const { calls, audits } = await methods(value as never);
    const answers: Record<string, unknown> = {};

    for (const [name, call] of Object.entries(calls)) answers[name] = await call();

    expect(answers).toEqual(Object.fromEntries(Object.keys(calls).map((name) => [name, NOT_LIVE])));

    // Nothing names a user: the value names none.
    for (const audit of audits)
      for (const row of audit.events) expect(row).not.toHaveProperty('userId');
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
