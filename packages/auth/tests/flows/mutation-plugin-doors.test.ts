// What the plugin doors write and log that the flow tests did not pin: the
// rows of an account the app disabled, the steps that run on a disable, and
// the labels and messages of failures. The mutation run
// (`bun run test:mutation`) holds these to account.
//
// `disableOnly` sets the disabled state without the revocation `disable` does,
// which is the moment each of these checks exists for.
import { describe, expect, it, vi } from 'vitest';

import { DISABLED_REASON } from '../../src/core/hooks';
import { membership } from '../../src/plugins/membership';
import { invitations } from '../../src/plugins/invitations';
import { revokeAllForUser, revokeForDisabled } from '../../src/plugins/api-keys/manage';
import type { Runtime as ApiKeysRuntime } from '../../src/plugins/api-keys/runtime';
import { dropProviderTokens } from '../../src/plugins/oauth/linking';
import type { Runtime as OAuthRuntime } from '../../src/plugins/oauth/runtime';
import { MemoryInvitationStore, MemoryMembershipStore } from '../../src/testing';
import { invitationApp } from '../invitations/setup';
import { acting, membershipApp } from '../membership/setup';
import { oauthApp } from '../oauth/setup';
import { EMAIL, twoFactorApp } from '../two-factor/setup';
import { meta, PASSWORD, settled } from './setup';

type Stores = ReturnType<typeof twoFactorApp>['stores'];

/** Marks the account disabled in the user store, leaving its sessions alone. */
function disableOnly(stores: Stores, userId: string): void {
  const find = stores.users.findDisabled?.bind(stores.users);

  stores.users.findDisabled = async (id) =>
    id === userId ? ({ reason: 'support' } as never) : ((await find?.(id)) ?? null);

  const state = stores.users.findAccountState?.bind(stores.users);

  if (state)
    stores.users.findAccountState = async (id) => {
      const found = await state(id);

      return found !== null && id === userId
        ? { ...found, disabled: { reason: 'support' } as never }
        : found;
    };
}

/** The audit rows of these types, without their meta. */
function rows(app: { audit: { events: readonly object[] } }, ...types: string[]) {
  return (app.audit.events as readonly { type: string; meta?: unknown }[])
    .filter((e) => types.includes(e.type))
    .map(({ meta: _meta, ...event }) => event);
}

const refused = (type: string, userId: string) => ({ type, userId, reason: DISABLED_REASON });

const signInRefused = (userId: string, via: string) => ({
  type: 'login.failure',
  userId,
  reason: DISABLED_REASON,
  data: { via },
});

describe('two-factor doors of a disabled account', () => {
  it('files a refused enrollment of a live session under two_factor.refused', async () => {
    const t = twoFactorApp();
    const { session } = await t.signedIn();

    disableOnly(t.stores, session.userId);

    expect(await t.auth.twoFactor.enroll({ session, meta: meta() })).toMatchObject({
      ok: false,
      reason: DISABLED_REASON,
    });

    expect(rows(t, 'two_factor.refused')).toEqual([refused('two_factor.refused', session.userId)]);
  });

  it('files a refused enrollment from a leftover challenge the same way', async () => {
    const t = twoFactorApp({ required: () => true });

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();

    const userId = (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';
    const started = await t.auth.twoFactor.challenge({ userId, meta: meta() });

    if (!started.ok || !started.value) throw new Error('expected a challenge');

    disableOnly(t.stores, userId);

    expect(
      await t.auth.twoFactor.enroll({ challenge: started.value.challenge, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: DISABLED_REASON });

    expect(rows(t, 'two_factor.refused')).toEqual([refused('two_factor.refused', userId)]);
  });

  it('says `app` on the challenge an app asks for, with and without the disclosure', async () => {
    for (const revealDisabled of [false, true]) {
      const t = twoFactorApp({}, { accounts: { revealDisabled } });
      const { session } = await t.signedIn();

      disableOnly(t.stores, session.userId);

      expect(
        await t.auth.twoFactor.challenge({ userId: session.userId, meta: meta() }),
      ).toMatchObject({ ok: false, reason: DISABLED_REASON });

      expect(rows(t, 'login.failure')).toEqual([signInRefused(session.userId, 'app')]);
    }
  });

  it('says `second-factor` for a code that arrives after the disable', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();
    const { challenge } = await t.challenged();

    disableOnly(t.stores, userId);

    const done = await t.auth.twoFactor.verifyChallenge({
      challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      meta: meta(),
    });

    expect(done).toMatchObject({ ok: false, reason: DISABLED_REASON });
    expect(rows(t, 'login.failure')).toEqual([signInRefused(userId, 'second-factor')]);
  });

  it('steps up a session that is no longer fresh', async () => {
    const t = twoFactorApp();
    const { session, secret } = await t.enrolled();

    t.clock.advance(11 * 60_000);

    expect(
      await t.auth.twoFactor.stepUp({
        session,
        proof: { kind: 'totp', code: t.codeFor(secret) },
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });
});

describe('OAuth doors of a disabled account', () => {
  it('takes back a link written as the account was disabled, and says both', async () => {
    const t = await oauthApp();
    const ada = await t.passwordUser();
    const link = t.store.link.bind(t.store);

    t.store.link = async (account) => {
      const written = await link(account);

      disableOnly(t.stores, ada.userId);

      return written;
    };

    t.idp.user('s', { email: ada.email, emailVerified: true });

    expect(await t.signIn('s')).toMatchObject({ ok: false, reason: DISABLED_REASON });

    expect(rows(t, 'oauth.unlinked')).toEqual([
      { ...refused('oauth.unlinked', ada.userId), data: { provider: 'acme' } },
    ]);

    expect(rows(t, 'login.failure')).toEqual([signInRefused(ada.userId, 'oauth')]);
  });

  it('files a link from the session under oauth.link_refused, before and after the write', async () => {
    for (const when of ['before', 'during'] as const) {
      const t = await oauthApp();
      const ada = await t.passwordUser();
      const link = t.store.link.bind(t.store);

      t.store.link = async (account) => {
        const written = await link(account);

        if (when === 'during') disableOnly(t.stores, ada.userId);

        return written;
      };

      const started = await t.auth.oauth.authorizeLink({
        session: ada.session,
        provider: 'acme',
        meta: meta(),
      });

      if (!started.ok) throw new Error(started.reason);

      t.idp.user('s', { email: ada.email, emailVerified: true });

      if (when === 'before') disableOnly(t.stores, ada.userId);

      const done = await t.finish(
        t.idp.approve(started.value.url, 's'),
        t.cookieHeader(started.value),
        { session: ada.session },
      );

      expect(done, when).toMatchObject({ ok: false, code: 'session_expired' });

      expect(rows(t, 'oauth.link_refused'), when).toEqual([
        refused('oauth.link_refused', ada.userId),
      ]);
    }
  });

  it('keeps the reason of a disabled account and names a session that is not live', async () => {
    const t = await oauthApp();
    const ada = await t.passwordUser();
    const tokens = () => t.auth.oauth.providerTokens({ session: ada.session, provider: 'acme' });

    // Not fresh is fine here: reading asks for a live session only.
    t.clock.advance(11 * 60_000);
    expect(await tokens()).toEqual({ ok: true, value: null });

    await t.auth.logout({ token: ada.token, meta: meta() });

    expect(await tokens()).toEqual({
      ok: false,
      code: 'session_expired',
      reason: 'session_not_live',
    });

    const eve = await t.passwordUser('eve@example.com');

    disableOnly(t.stores, eve.userId);

    expect(
      await t.auth.oauth.providerTokens({ session: eve.session, provider: 'acme' }),
    ).toMatchObject({ ok: false, reason: DISABLED_REASON });
  });

  it('drops the tokens of an account that holds only one of them', async () => {
    const setTokens = vi.fn();

    const held = (subject: string, accessToken: string | null, refreshToken: string | null) => ({
      provider: 'acme',
      subject,
      accessToken,
      refreshToken,
    });

    const r = {
      store: {
        listByUser: async () => [
          held('access', 'a', null),
          held('refresh', null, 'r'),
          held('none', null, null),
        ],
        setTokens,
      },
    } as unknown as OAuthRuntime;

    await dropProviderTokens(r, 'u1');

    expect(setTokens.mock.calls.map((call: unknown[]) => call[1])).toEqual(['access', 'refresh']);
  });
});

describe('revoking API keys for a user', () => {
  const runtime = (revokeAll: () => Promise<string[]>) => {
    const emit = vi.fn(async () => {});

    const r = {
      store: { revokeAll },
      core: { emit, logger: { error: vi.fn(), warn: vi.fn() } },
    } as unknown as ApiKeysRuntime;

    return { r, emit };
  };

  const revoked = { type: 'api_key.revoked', userId: 'u1', data: { count: 1 } };

  it('audits with the meta it was given, or without one', async () => {
    const { r, emit } = runtime(async () => ['k1']);

    await revokeAllForUser(r, { userId: 'u1', meta: meta() });
    await revokeAllForUser(r, { userId: 'u1' });

    expect(emit.mock.calls).toEqual([
      [revoked, meta()],
      [revoked, undefined],
    ]);
  });

  it('fails a disable whose keys could not be revoked', async () => {
    const { r } = runtime(async () => {
      throw new Error('down');
    });

    await expect(revokeForDisabled(r, 'u1')).rejects.toThrow(
      'apiKeys: keys not revoked for the disabled account',
    );
  });
});

describe('invitation steps', () => {
  it('deletes what a disabled account had invited', async () => {
    const t = invitationApp();
    const inviter = await t.user({ canInvite: true });

    await t.invite(inviter, 'new@example.com');

    const deleteByInviter = vi.spyOn(t.store, 'deleteByInviter');

    const { onAccountDisabled } = t.auth.context.hooks as unknown as {
      onAccountDisabled: readonly ((input: { userId: string }) => Promise<void>)[];
    };

    for (const hook of [onAccountDisabled].flat()) await hook({ userId: inviter.userId });

    expect(deleteByInviter).toHaveBeenCalledWith(inviter.userId);
  });

  it('says which store method an erasure is missing', () => {
    const store = new MemoryInvitationStore();

    (store as { deleteByEmail?: unknown }).deleteByEmail = undefined;

    const plugin = invitations({
      store,
      authorize: () => true,
      onAccept: () => {},
      url: (token) => `https://app.example/invite#${token}`,
    });

    const plan = plugin.hooks?.beforeAccountDeletion as (input: never) => unknown;

    expect(() => plan({} as never)).toThrow(
      'invitations: deleting an account needs an invitation store with deleteByEmail',
    );
  });

  it('names the mail task and the inviter when the invitation mail is dropped', async () => {
    const error = vi.fn();

    const t = invitationApp(
      {},
      { logger: { warn: vi.fn(), error }, background: { maxPending: 1 } },
    );

    const inviter = await t.user({ canInvite: true });

    await settled();

    // From here a mail never settles: the first holds the only slot, the next is dropped.
    t.mailer.send = () => new Promise<void>(() => {});

    for (const email of ['first@example.com', 'second@example.com'])
      await t.auth.invitations.create({
        session: inviter.session,
        scope: 'org_1',
        email,
        payload: { role: 'member' },
        meta: meta(),
      });

    expect(error).toHaveBeenCalledWith(
      'Background task dropped: mail invitation',
      expect.objectContaining({ userId: inviter.userId }),
    );
  });
});

describe('membership edges', () => {
  it('says when a step runs before createAuth bound the plugin', () => {
    const plugin = membership({ store: new MemoryMembershipStore(), adminRoles: ['admin'] });

    const erase = plugin.hooks?.onAccountDeleted as (input: never) => unknown;

    expect(() => erase({ userId: 'u', scopes: new Map() } as never)).toThrow(
      'membership: the plugin is not bound to createAuth',
    );
  });

  it('refuses only an add for a target whose account is being deleted', async () => {
    const t = membershipApp({ canManage: () => true });
    const admin = await t.member('admin');
    const target = await t.member('member');

    t.stores.users.findDisabled = async (id) =>
      id === target.userId ? ({ reason: 'deletion' } as never) : null;

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).toMatchObject({ ok: true });
  });

  it('names the action on the row of a session that names no user', async () => {
    const t = membershipApp();
    const target = await t.member('member');

    await t.auth.membership.remove({ ...acting({ session: {} as never }, target) });

    expect(rows(t, 'membership.refused')).toEqual([
      expect.objectContaining({
        data: expect.objectContaining({ action: 'remove' }) as unknown,
      }),
    ]);
  });
});
