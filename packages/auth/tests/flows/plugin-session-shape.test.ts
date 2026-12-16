// A plain JavaScript caller can hand a plugin method something that is not a
// session object at all. The methods below answer that as a session that is
// not live, instead of throwing a TypeError or reading a user id off it,
// through `requireActingSession` or a shape check before the session is read.
// No audit row names a user; the methods with a shape check write their own
// refusal row.
import { describe, expect, it } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { invitationApp } from '../invitations/setup';
import type { EmailDomainPolicy } from '../../src';
import { membershipApp } from '../membership/setup';
import { meta } from './setup';
import { oauthApp } from '../oauth/setup';
import { twoFactorApp } from '../two-factor/setup';

const NOT_LIVE = { ok: false, code: 'session_expired', reason: 'session_not_active' };

/** The methods whose shape check writes their own refusal row, by its type. */
const RECORDED: Record<string, string> = {
  'invitations.create': 'invitation.refused',
  'invitations.list': 'invitation.refused',
  'invitations.revoke': 'invitation.refused',
  'membership.add': 'membership.refused',
  'membership.changeRole': 'membership.refused',
  'membership.remove': 'membership.refused',
  'oauth.accounts': 'oauth.failed',
  'oauth.providerTokens': 'oauth.failed',
  'twoFactor.disable': 'two_factor.refused',
  'twoFactor.regenerateRecoveryCodes': 'two_factor.refused',
  'apiKeys.list': 'api_key.refused',
  'apiKeys.revoke': 'api_key.refused',
  'apiKeys.revokeAll': 'api_key.refused',
};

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
    'deviceCode.lookup': () =>
      device.auth.deviceCode.lookup({ session, userCode: 'ABCD-EFGH', meta: meta() }),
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

    const rowsWritten: Record<string, string[]> = {};

    for (const [name, call] of Object.entries(calls)) {
      const before = audits.map((audit) => audit.events.length);

      answers[name] = await call();

      rowsWritten[name] = audits
        .flatMap((audit, i) => audit.events.slice(before[i]))
        .filter((row) => row.reason === 'session_not_active')
        .map((row) => row.type);
    }

    // The methods this check was added to record the refusal, as a refusal of
    // theirs always is: one row, naming no user.
    for (const [name, type] of Object.entries(RECORDED))
      expect([name, rowsWritten[name]]).toEqual([name, [type]]);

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

describe('invitations.accept given a value that is not a session object', () => {
  /** An app with a live invitation for bob, and the domain policy to deny it later. */
  async function pendingInvite() {
    const denied = new Set<string>();
    const domainPolicy: EmailDomainPolicy = (domain) => (denied.has(domain) ? 'deny' : 'allow');
    const t = invitationApp({}, { email: { domainPolicy } });
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'bob@example.com');

    return { t, token, denied };
  }

  it.each([
    ['a string', 'a-session-id'],
    ['an object without a user id', { id: 'x' }],
    ['an object with a non-string user id', { id: 'x', userId: 1 }],
    ['an object without an id', { userId: 'victim' }],
  ])('answers session_expired for %s, after the token checks', async (_, value) => {
    const { t, token } = await pendingInvite();
    const before = t.audit.events.length;

    expect(
      await t.auth.invitations.accept({ session: value as never, token, meta: meta() }),
    ).toEqual(NOT_LIVE);

    const rows = t.audit.events.slice(before);

    expect(rows).toEqual([
      expect.objectContaining({ type: 'invitation.refused', reason: 'session_not_active' }),
    ]);

    expect(rows[0]).not.toHaveProperty('userId');

    // A token that is no live invitation still answers first.
    expect(
      await t.auth.invitations.accept({
        session: value as never,
        token: 'x'.repeat(43),
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('names no user on a denied domain refusal for an object without an id', async () => {
    const { t, token, denied } = await pendingInvite();

    denied.add('example.com');

    const before = t.audit.events.length;

    expect(
      await t.auth.invitations.accept({
        session: { userId: 'victim' } as never,
        token,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'email_domain_not_allowed' });

    const rows = t.audit.events.slice(before);

    expect(rows).toContainEqual(expect.objectContaining({ reason: 'email_domain_denied' }));

    for (const row of rows) expect(row).not.toHaveProperty('userId');
  });
});

describe('invitations.accept with acceptWithoutSession on', () => {
  it.each([
    ['undefined', undefined],
    ['an empty string', ''],
    ['zero', 0],
  ])('accepts nothing for %s: only null means no session', async (_, value) => {
    const t = invitationApp({ acceptWithoutSession: true });
    const inviter = await t.user({ canInvite: true });

    await t.user({ email: 'bob@example.com' });

    const { token } = await t.invite(inviter, 'bob@example.com');

    expect(
      await t.auth.invitations.accept({ session: value as never, token, meta: meta() }),
    ).toEqual(NOT_LIVE);

    expect(t.onAccept).not.toHaveBeenCalled();

    // The invitation is still there for null, the caller with no session.
    expect(await t.auth.invitations.accept({ session: null, token, meta: meta() })).toMatchObject({
      ok: true,
    });
  });
});

describe('invitations.accept with acceptWithoutSession off', () => {
  it.each([
    ['null', null],
    ['undefined', undefined],
    ['an empty string', ''],
    ['zero', 0],
  ])('answers session_required for %s, before the token is read', async (_, value) => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { token } = await t.invite(inviter, 'bob@example.com');

    expect(
      await t.auth.invitations.accept({ session: value as never, token, meta: meta() }),
    ).toEqual({ ok: false, code: 'forbidden', reason: 'session_required' });
  });
});
