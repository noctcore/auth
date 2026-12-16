// auth.accounts.disable and the plugins: what each one ends for a disabled
// account, and how each refuses one whose state was written alone (as when
// every step after the state failed).
import { describe, expect, it, vi } from 'vitest';

import { AccountStepError } from '../../src';
import { apiKeys } from '../../src/plugins/api-keys';
import { oauth, oidc } from '../../src/plugins/oauth';
import {
  MemoryApiKeyStore,
  MemoryProviderAccountStore,
  type MemoryUserStore,
} from '../../src/testing';
import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { invitationApp, SCOPE as INVITE_SCOPE } from '../invitations/setup';
import { acting, membershipApp, SCOPE as MEMBER_SCOPE } from '../membership/setup';
import { oauthApp } from '../oauth/setup';
import { testCipher, twoFactorApp } from '../two-factor/setup';
import { meta } from './setup';

/** Writes the disabled state alone. */
async function stateOnly(
  t: { stores: { users: MemoryUserStore }; clock: { now(): number } },
  userId: string,
) {
  await t.stores.users.disableAccount(userId, {
    disabledAt: t.clock.now(),
    reason: 'banned',
    actor: null,
  });
}

describe('accounts.disable and the API keys plugin', () => {
  it('revokes every key of the account', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const created = await t.key(owner);

    expect((await t.verify(created.token)).ok).toBe(true);

    await t.auth.accounts.disable({ userId: owner.userId, reason: 'banned' });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
    expect((await t.verify(created.token)).ok).toBe(false);

    expect(t.audit.events.find((e) => e.type === 'api_key.revoked')).toMatchObject({
      userId: owner.userId,
      reason: 'sessions_account-disabled',
    });
  });

  it('refuses a key, and a new one, for an account whose state was written alone', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const created = await t.key(owner);

    await stateOnly(t, owner.userId);

    expect(await t.verify(created.token)).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'disabled_account',
    });

    // From a session, the answer of a session that ended.
    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'late',
        scopes: ['repo:read'],
        expiresIn: '30d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });
  });

  it('a grant approved before the state was written mints no key', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    const grant = await t.auth.apiKeys.authorizeCreation({
      session: owner.session,
      name: 'cli',
      scopes: ['repo:read'],
      expiresIn: '30d',
      meta: meta(),
    });

    if (!grant.ok) throw new Error('authorizeCreation failed');

    await stateOnly(t, owner.userId);

    // No session here: the answer of an owner who is gone.
    expect(
      await t.auth.apiKeys.createFromGrant({ grant: grant.value.grant, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'disabled_account' });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });

  it('a key store that fails fails the hooks step, and a repeat finishes it', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.key(owner);

    const revoke = t.store.revokeAll.bind(t.store);

    t.store.revokeAll = async () => {
      throw new Error('key store down');
    };

    const failed = await t.auth.accounts
      .disable({ userId: owner.userId, reason: 'banned' })
      .catch((error: unknown) => error);

    expect(failed).toBeInstanceOf(AccountStepError);
    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);

    t.store.revokeAll = revoke;

    expect(await t.auth.accounts.disable({ userId: owner.userId, reason: 'banned' })).toEqual({
      result: 'already',
    });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });
});

describe('accounts.disable and the two-factor plugin', () => {
  it('deletes the trusted devices and a pending enrolment, and keeps a confirmed factor', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();
    const pending = await t.signedIn('grace@example.com');

    await t.auth.twoFactor.enroll({ session: pending.session, meta: meta() });

    const done = await t.auth.twoFactor.verifyChallenge({
      challenge: (await t.challenged()).challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      rememberDevice: true,
      meta: meta(),
    });

    const device = done.ok ? (done.value.trustedDevice?.token ?? '') : '';

    expect(device).not.toBe('');

    await t.auth.accounts.disable({ userId, reason: 'banned' });
    await t.auth.accounts.disable({ userId: pending.session.userId, reason: 'banned' });

    const devices = (t.store as unknown as { devices: Map<string, { userId: string }> }).devices;

    expect([...devices.values()].filter((d) => d.userId === userId)).toEqual([]);
    expect(await t.store.findFactor(pending.session.userId)).toBeNull();
    expect((await t.store.findFactor(userId))?.confirmed).toBe(true);
  });
});

describe('accounts.disable racing the two-factor plugin', () => {
  it('a disable that lands after stepUp read the state still lets its proof spend a recovery code', async () => {
    const t = twoFactorApp();
    const { session, userId, recoveryCodes } = await t.enrolled();
    const codes = await t.store.countRecoveryCodes(userId);
    const find = t.store.findFactor.bind(t.store);

    // The state lands after the session check, when the proof is checked.
    t.store.findFactor = async (id) => {
      await stateOnly(t, userId);

      return find(id);
    };

    const stepped = await t.auth.twoFactor.stepUp({
      session,
      proof: { kind: 'recovery-code', code: recoveryCodes[0] ?? '' },
      meta: meta(),
    });

    expect(stepped.ok).toBe(true);
    expect(await t.stores.users.findDisabled(userId)).not.toBeNull();
    expect(await t.store.countRecoveryCodes(userId)).toBe(codes - 1);
  });

  it('a confirmation whose take-back throws leaves the factor confirmed', async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();
    const { userId } = session;
    const started = await t.auth.twoFactor.enroll({ session, meta: meta() });

    if (!started.ok) throw new Error('enroll failed');

    const replace = t.store.replaceRecoveryCodes.bind(t.store);

    // The state lands once the factor and its codes are written; the
    // take-back's delete then fails.
    t.store.replaceRecoveryCodes = async (id, hashes) => {
      await replace(id, hashes);
      await stateOnly(t, userId);
    };

    t.store.deleteFactor = async () => {
      throw new Error('two-factor store down');
    };

    await expect(
      t.auth.twoFactor.confirmEnrollment({
        session,
        code: t.codeFor(started.value.secret),
        meta: meta(),
      }),
    ).rejects.toThrow('two-factor store down');

    expect((await t.store.findFactor(userId))?.confirmed).toBe(true);
    expect(await t.store.countRecoveryCodes(userId)).toBeGreaterThan(0);
  });
});

describe('accounts.disable and the OAuth plugin', () => {
  it('drops the stored provider tokens and keeps the link', async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    await t.store.link({
      provider: 'acme',
      subject: 'sub-1',
      userId: user.userId,
      issuer: null,
      createdAt: t.clock.now(),
      accessToken: 'sealed-access',
      refreshToken: 'sealed-refresh',
      accessTokenExpiresAt: t.clock.now() + 60_000,
    });

    await t.store.link({
      provider: 'beta',
      subject: 'sub-2',
      userId: user.userId,
      issuer: null,
      createdAt: t.clock.now(),
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    await t.store.link({
      provider: 'gamma',
      subject: 'sub-3',
      userId: user.userId,
      issuer: null,
      createdAt: t.clock.now(),
      accessToken: null,
      refreshToken: 'sealed-refresh-only',
      accessTokenExpiresAt: null,
    });

    const setTokens = t.store.setTokens.bind(t.store);
    const written: string[] = [];

    t.store.setTokens = async (provider, subject, tokens) => {
      written.push(subject);

      return setTokens(provider, subject, tokens);
    };

    await t.auth.accounts.disable({ userId: user.userId, reason: 'banned' });

    // A link with no tokens is not written to.
    expect(written.sort()).toEqual(['sub-1', 'sub-3']);

    const accounts = await t.store.listByUser(user.userId);

    expect(accounts.filter((a) => a.subject !== 'sub-2').map((a) => a.refreshToken)).toEqual([
      null,
      null,
    ]);

    expect(accounts.filter((a) => a.subject === 'sub-1')).toEqual([
      expect.objectContaining({
        subject: 'sub-1',
        accessToken: null,
        refreshToken: null,
        accessTokenExpiresAt: null,
      }),
    ]);
  });

  /** A user signed in once through `acme` as `s`, with the tokens kept sealed. */
  async function linkedWithTokens() {
    const t = await oauthApp({ plugin: { tokens: { cipher: testCipher().cipher } } });

    t.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const first = await t.signIn('s');

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    const session = first.value.session.session;

    return { t, session, userId: session.userId };
  }

  it('a session of an account whose state was written alone gets no provider tokens', async () => {
    const { t, session, userId } = await linkedWithTokens();

    expect((await t.auth.oauth.providerTokens({ session, provider: 'acme' })).ok).toBe(true);

    // The tokens are still stored: only the state was written.
    await stateOnly(t, userId);

    expect(await t.auth.oauth.providerTokens({ session, provider: 'acme' })).toEqual({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    // The links can still be listed: that hands out nothing.
    expect((await t.auth.oauth.accounts(session)).ok).toBe(true);
  });

  it('a provider sign-in after the disable stores no tokens and is refused like any issue', async () => {
    const { t, userId } = await linkedWithTokens();

    await t.auth.accounts.disable({ userId, reason: 'banned' });

    const setTokens = vi.spyOn(t.store, 'setTokens');

    expect(await t.signIn('s')).toMatchObject({
      ok: false,
      code: 'invalid_credentials',
      reason: 'disabled_account',
    });

    expect(setTokens).not.toHaveBeenCalled();
    expect((await t.store.find('acme', 's'))?.accessToken).toBeNull();
  });

  it('tokens a sign-in writes while the disable lands are dropped again', async () => {
    const { t, userId } = await linkedWithTokens();
    const setTokens = t.store.setTokens.bind(t.store);
    let raced = false;

    // The disable runs whole between the sign-in's check and its write.
    t.store.setTokens = async (provider, subject, tokens) => {
      if (!raced && tokens.accessToken !== null) {
        raced = true;
        await t.auth.accounts.disable({ userId, reason: 'banned' });
      }

      return setTokens(provider, subject, tokens);
    };

    expect((await t.signIn('s')).ok).toBe(false);
    expect(raced).toBe(true);

    expect(await t.store.find('acme', 's')).toMatchObject({
      accessToken: null,
      refreshToken: null,
    });
  });

  /** Finishes a link of `s` started from `session`. */
  async function linkCallback(
    t: Awaited<ReturnType<typeof oauthApp>>,
    session: Parameters<typeof t.auth.oauth.authorizeLink>[0]['session'],
  ) {
    const begun = await t.auth.oauth.authorizeLink({ session, provider: 'acme', meta: meta() });

    if (!begun.ok) throw new Error('authorizeLink failed');

    return t.finish(t.idp.approve(begun.value.url, 's'), t.cookieHeader(begun.value), { session });
  }

  it.each(['auto-link', 'link callback', 'provider sign-up'] as const)(
    'the %s takes its link back when the disable state lands before the link write',
    async (path) => {
      const t = await oauthApp();
      const user = await t.passwordUser('n@example.com');

      t.idp.user('s', { email: 'n@example.com', emailVerified: true });
      t.idp.user('new', { email: 'new@example.com', emailVerified: true });

      const write = t.store.link.bind(t.store);
      let linkedTo: string | null = null;

      // The state lands after the flow's checks, before its link write and
      // before the disable's revocation moves the epoch.
      t.store.link = async (account) => {
        linkedTo = account.userId;
        await stateOnly(t, account.userId);

        return write(account);
      };

      const answer =
        path === 'link callback'
          ? await linkCallback(t, user.session)
          : await t.signIn(path === 'auto-link' ? 's' : 'new');

      expect(answer).toMatchObject({ ok: false, reason: 'disabled_account' });
      expect(linkedTo).not.toBeNull();
      expect(await t.store.listByUser(linkedTo ?? '')).toEqual([]);
    },
  );

  it('a session of an account whose state was written alone links and unlinks nothing', async () => {
    const t = await oauthApp();
    const user = await t.passwordUser();

    t.idp.user('added', { email: 'a@example.com', emailVerified: true });

    await t.store.link({
      provider: 'beta',
      subject: 'kept',
      userId: user.userId,
      issuer: null,
      createdAt: t.clock.now(),
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    // A link started before the state was written, finished after it.
    const begun = await t.auth.oauth.authorizeLink({
      session: user.session,
      provider: 'acme',
      meta: meta(),
    });

    if (!begun.ok) throw new Error('authorizeLink failed');

    await stateOnly(t, user.userId);

    expect(
      await t.finish(t.idp.approve(begun.value.url, 'added'), t.cookieHeader(begun.value), {
        session: user.session,
      }),
    ).toMatchObject({ ok: false, reason: 'disabled_account' });

    expect(
      await t.auth.oauth.authorizeLink({ session: user.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'disabled_account' });

    expect(
      await t.auth.oauth.unlink({ session: user.session, provider: 'beta', meta: meta() }),
    ).toMatchObject({ ok: false, reason: 'disabled_account' });

    expect((await t.store.listByUser(user.userId)).map((a) => a.subject)).toEqual(['kept']);
  });
});

describe('accounts.disable and the invitations plugin', () => {
  it.each([true, false])(
    'refuses an invitation from an inviter whose state was written alone (recheckInviter %s)',
    async (recheckInviter) => {
      const t = invitationApp({ recheckInviter });
      const inviter = await t.user({ canInvite: true });
      const invited = await t.user({ email: 'grace@example.com' });
      const { token } = await t.invite(inviter, 'grace@example.com');

      await stateOnly(t, inviter.userId);

      expect(
        await t.auth.invitations.accept({ session: invited.session, token, meta: meta() }),
      ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'inviter_disabled' });

      expect(t.onAccept).not.toHaveBeenCalled();
    },
  );

  it('an account whose state was written alone accepts nothing, from a session or without one', async () => {
    const t = invitationApp({ acceptWithoutSession: true });
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');

    await stateOnly(t, invited.userId);

    expect(
      await t.auth.invitations.accept({ session: invited.session, token, meta: meta() }),
    ).toEqual({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    // Without a session: the answer of a missing account.
    expect(await t.auth.invitations.accept({ session: null, token, meta: meta() })).toEqual({
      ok: false,
      code: 'forbidden',
      reason: 'disabled_account',
    });

    expect(await t.store.listByScope(INVITE_SCOPE, t.clock.now())).toHaveLength(1);
    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('a disable that lands after the session check of an accept is still refused before the spend', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');
    const find = t.stores.users.findById.bind(t.stores.users);

    // The state lands when the accept reads the account, after the session check.
    t.stores.users.findById = async (id) => {
      if (id === invited.userId) await stateOnly(t, invited.userId);

      return find(id);
    };

    expect(
      await t.auth.invitations.accept({ session: invited.session, token, meta: meta() }),
    ).toEqual({ ok: false, code: 'forbidden', reason: 'disabled_account' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'invitation.refused',
      userId: invited.userId,
      reason: 'disabled_account',
    });

    expect(await t.store.listByScope(INVITE_SCOPE, t.clock.now())).toHaveLength(1);
    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('a disable that lands after the second read of an accept does not stop its spend', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const { token } = await t.invite(inviter, 'grace@example.com');
    const disabled = t.stores.users.findDisabled.bind(t.stores.users);

    // The state lands when the spend reads the inviter, after the accept read the account's own.
    t.stores.users.findDisabled = async (id) => {
      if (id === inviter.userId) await stateOnly(t, invited.userId);

      return disabled(id);
    };

    expect(
      await t.auth.invitations.accept({ session: invited.session, token, meta: meta() }),
    ).toMatchObject({ ok: true });

    expect(await t.stores.users.findDisabled(invited.userId)).not.toBeNull();
    expect(await t.store.listByScope(INVITE_SCOPE, t.clock.now())).toHaveLength(0);
    expect(t.onAccept).toHaveBeenCalledTimes(1);
  });

  it('an invitation stored after the disable cannot be accepted until the inviter is enabled', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const invited = await t.user({ email: 'grace@example.com' });
    const later = await t.user({ email: 'lin@example.com' });

    // As stored by a request that read the account as open before the state.
    const kept = await t.invite(inviter, 'grace@example.com');
    const tried = await t.invite(inviter, 'lin@example.com');

    await stateOnly(t, inviter.userId);

    expect(
      await t.auth.invitations.accept({ session: later.session, token: tried.token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'inviter_disabled' });

    await t.auth.accounts.enable({ userId: inviter.userId });

    // The one an accept tried while the inviter was disabled was withdrawn.
    expect(
      await t.auth.invitations.accept({ session: later.session, token: tried.token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(
      await t.auth.invitations.accept({
        session: invited.session,
        token: kept.token,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });

  it('a session of an account whose state was written alone creates, lists and revokes no invitation', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });
    const { invitation } = await t.invite(inviter, 'kept@example.com');
    const mails = t.mailer.sent.length;

    await stateOnly(t, inviter.userId);

    const refusal = { ok: false, code: 'session_expired', reason: 'disabled_account' };
    const base = { session: inviter.session, scope: INVITE_SCOPE, meta: meta() };

    expect(await t.auth.invitations.create({ ...base, email: 'grace@example.com' })).toMatchObject(
      refusal,
    );

    expect(await t.auth.invitations.list(base)).toMatchObject(refusal);
    expect(await t.auth.invitations.revoke({ ...base, id: invitation.id })).toMatchObject(refusal);

    expect((await t.store.listByScope(INVITE_SCOPE, t.clock.now())).map((i) => i.id)).toEqual([
      invitation.id,
    ]);

    expect(t.mailer.sent).toHaveLength(mails);
  });
});

describe('accounts.disable and the membership plugin', () => {
  it('an actor whose state was written alone adds, changes and removes nobody', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');
    const outsider = await t.member(null);

    await stateOnly(t, admin.userId);

    const refusal = { ok: false, code: 'session_expired', reason: 'disabled_account' };

    expect(
      await t.auth.membership.add({ ...acting(admin, outsider), role: 'member' }),
    ).toMatchObject(refusal);

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).toMatchObject(refusal);

    expect(await t.auth.membership.remove(acting(admin, target))).toMatchObject(refusal);

    expect(await t.store.findMember(MEMBER_SCOPE, outsider.userId)).toBeNull();
    expect((await t.store.findMember(MEMBER_SCOPE, target.userId))?.role).toBe('member');

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'membership.refused',
      reason: 'disabled_account',
      data: { action: 'remove' },
    });
  });
});

describe('accounts.disable and the device-code plugin', () => {
  it('refuses an approval from a session of an account whose state was written alone', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user('admin');
    const started = await t.start();

    await stateOnly(t, owner.userId);

    expect(await t.approve(owner, started.userCode)).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });
  });

  it('mints nothing for a login approved before the state was written', async () => {
    const t = deviceApp({ credential: 'session' });
    const owner = await t.user('admin');
    const started = await t.start();

    expect((await t.approve(owner, started.userCode)).ok).toBe(true);

    await stateOnly(t, owner.userId);

    expect((await t.poll(started.deviceCode)).ok).toBe(false);
  });
});

describe('the onAccountDisabled hooks of a plugin no createAuth set up', () => {
  it('do nothing', async () => {
    const keys = apiKeys({
      store: new MemoryApiKeyStore(),
      prefix: 'acme',
      scopes: ['repo:read'],
      permits: () => true,
      isActive: 'no-disabled-accounts',
    });

    const store = new MemoryProviderAccountStore();

    const provider = oidc({
      id: 'acme',
      issuer: 'https://idp.example',
      clientId: 'client',
      redirectUri: 'https://app.example/callback',
    });

    const links = oauth({ store, providers: [provider] });

    await store.link({
      provider: 'acme',
      subject: 's',
      userId: 'u1',
      issuer: null,
      createdAt: 0,
      accessToken: 'sealed',
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    for (const plugin of [keys, links]) {
      const hook = plugin.hooks?.onAccountDisabled as (context: {
        userId: string;
      }) => Promise<void>;

      await expect(hook({ userId: 'u1' })).resolves.toBeUndefined();
    }

    expect((await store.listByUser('u1'))[0]?.accessToken).toBe('sealed');
  });
});
