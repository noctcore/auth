// auth.accounts.delete and the plugins: what each one erases for a deleted
// account (onAccountDeleted), the membership plugin's last-admin plan
// (beforeAccountDeletion) and its decisions, and the config errors raised
// before anything is written for a plugin store that cannot erase.
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AccountStepError } from '../../src';
import { AuthConfigError } from '../../src';
import { SWEEP_HOOK_TIMEOUT_MS } from '../../src/flows/account-deletion';
import { MemoryInvitationStore, MemoryMembershipStore, memoryStores } from '../../src/testing';
import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { invitationApp, SCOPE as INVITE_SCOPE } from '../invitations/setup';
import { membershipApp, SCOPE } from '../membership/setup';
import { oauthApp } from '../oauth/setup';
import { twoFactorApp } from '../two-factor/setup';
import { meta, PASSWORD } from './setup';

const ACTOR = 'support-7';

describe('accounts.delete and the API keys plugin', () => {
  it('deletes every key; a key verified after the erasure is refused', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');
    const created = await t.key(owner);

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
    expect((await t.verify(created.token)).ok).toBe(false);
  });

  it('a key store failure keeps the user row; a repeat finishes', async () => {
    const t = apiKeyApp();
    const owner = await t.user('admin');

    await t.key(owner);

    const revokeAll = t.store.revokeAll.bind(t.store);

    t.store.revokeAll = async () => {
      throw new Error('key store down');
    };

    const failed = await t.auth.accounts
      .delete({ userId: owner.userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect(await t.stores.users.findById(owner.userId)).not.toBeNull();

    t.store.revokeAll = revokeAll;

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });
});

describe('accounts.delete and the two-factor plugin', () => {
  it('deletes the confirmed factor, the recovery codes and the trusted devices', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();

    const done = await t.auth.twoFactor.verifyChallenge({
      challenge: (await t.challenged()).challenge,
      proof: { kind: 'totp', code: t.codeFor(secret) },
      rememberDevice: true,
      meta: meta(),
    });

    expect(done.ok).toBe(true);
    expect(await t.store.countRecoveryCodes(userId)).toBeGreaterThan(0);

    await t.auth.accounts.delete({ userId, actor: ACTOR });

    const devices = (t.store as unknown as { devices: Map<string, { userId: string }> }).devices;

    expect(await t.store.findFactor(userId)).toBeNull();
    expect(await t.store.countRecoveryCodes(userId)).toBe(0);
    expect([...devices.values()].filter((d) => d.userId === userId)).toEqual([]);
  });

  it('a self-service deletion asks for the factor, and a code from the request passes', async () => {
    const t = twoFactorApp();
    const { secret, userId } = await t.enrolled();
    const passed = await t.passed(secret);

    // A password re-entry: a fresh session with no step-up in it.
    t.clock.advance(10 * 60_000 + 1);

    const fresh = await t.auth.reauthenticate({
      session: passed.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!fresh.ok) throw new Error(fresh.reason);

    const { session } = fresh.value;

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'second_factor_required',
    });

    expect(await t.stores.users.findById(userId)).not.toBeNull();

    t.clock.advance(30_000);

    expect(
      await t.auth.accounts.requestDeletion({
        session,
        secondFactor: t.codeFor(secret),
        meta: meta(),
      }),
    ).toEqual({ ok: true, value: { deleteAt: null } });

    expect(await t.stores.users.findById(userId)).toBeNull();
  });
});

describe('accounts.delete and the OAuth plugin', () => {
  it('removes every provider link with its tokens', async () => {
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

    await t.auth.accounts.delete({ userId: user.userId, actor: ACTOR });

    expect(await t.store.listByUser(user.userId)).toEqual([]);
    expect(await t.store.find('acme', 'sub-1')).toBeNull();
  });

  it('a link started before the erasure links nothing after it, with the states in their own store', async () => {
    const t = await oauthApp({ plugin: { stateStore: memoryStores().tokens } });
    const user = await t.passwordUser();

    t.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    const started = await t.auth.oauth.authorizeLink({
      session: user.session,
      provider: 'acme',
      meta: meta(),
    });

    if (!started.ok) throw new Error(started.reason);

    await t.auth.accounts.delete({ userId: user.userId, actor: ACTOR });

    const finished = await t.finish(
      t.idp.approve(started.value.url, 's'),
      t.cookieHeader(started.value),
      { session: user.session },
    );

    expect(finished.ok).toBe(false);
    expect(await t.store.find('acme', 's')).toBeNull();
    expect(await t.store.listByUser(user.userId)).toEqual([]);
  });
});

describe('the sweep after the user row', () => {
  it('removes a membership an admin added after the walk', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const victim = await t.member('member');
    const listByUser = t.store.listByUser.bind(t.store);
    let slipped = false;

    // An add that passed its check before the erasure closed the account
    // lands just after the erasure listed the memberships.
    t.store.listByUser = async (userId) => {
      const found = await listByUser(userId);
      // The walk of the hooks step: the plan before it read the list too.
      const walking = (await t.stores.users.findDisabled(userId))?.reason === 'deletion';

      if (walking && !slipped) {
        slipped = true;
        await t.store.addMember({ scope: 'org_2', userId, role: 'member' });
      }

      return found;
    };

    expect(await t.auth.accounts.delete({ userId: victim.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(slipped).toBe(true);
    expect(await t.store.findMember('org_2', victim.userId)).toBeNull();
    expect(await t.store.findMember(SCOPE, admin.userId)).toMatchObject({ role: 'admin' });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('a sweep that throws is logged and named on the audit row; the account is deleted all the same', async () => {
    const errors: unknown[][] = [];

    const t = membershipApp(
      {},
      {
        logger: {
          warn: () => undefined,
          error: (...args: unknown[]) => errors.push(args),
        },
        hooks: {
          afterAccountDeleted: () => {
            throw new Error('sweep down');
          },
        },
      },
    );

    const victim = await t.member('member');

    expect(await t.auth.accounts.delete({ userId: victim.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(errors).toEqual([
      [
        'An afterAccountDeleted hook failed; the account is deleted',
        { userId: victim.userId, owner: 'app', error: 'Error' },
      ],
    ]);

    // The membership plugin's own sweep ran and is not named; no address or error text.
    expect(t.audit.events.find((e) => e.type === 'account.deleted')?.data).toMatchObject({
      sweepFailed: 'app',
    });
  });

  it('a sweep that hangs is given up after the timeout, logged and named on the audit row', async () => {
    const errors: unknown[][] = [];

    const t = membershipApp(
      {},
      {
        logger: {
          warn: () => undefined,
          error: (...args: unknown[]) => errors.push(args),
        },
      },
    );

    const victim = await t.member('member');
    const listByUser = t.store.listByUser.bind(t.store);

    // The membership store hangs once the user row is gone: the sweep's read.
    t.store.listByUser = async (userId) =>
      (await t.stores.users.findById(userId))
        ? listByUser(userId)
        : new Promise<never>(() => undefined);

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });

    const deleting = t.auth.accounts.delete({ userId: victim.userId, actor: ACTOR });

    await vi.advanceTimersByTimeAsync(SWEEP_HOOK_TIMEOUT_MS - 1);
    expect(t.audit.types()).not.toContain('account.deleted');

    await vi.advanceTimersByTimeAsync(1);
    expect(await deleting).toEqual({ result: 'deleted' });

    expect(errors).toEqual([
      [
        'An afterAccountDeleted hook failed; the account is deleted',
        { userId: victim.userId, owner: 'membership', error: 'timeout' },
      ],
    ]);

    expect(t.audit.events.find((e) => e.type === 'account.deleted')?.data).toMatchObject({
      sweepFailed: 'membership',
    });
  });
});

describe('accounts.delete and the invitations plugin', () => {
  it('deletes the invitations the account sent and those to its address', async () => {
    const t = invitationApp({ authorize: () => true });
    const inviter = await t.user();
    const invitee = await t.user({ email: 'bob@example.com' });

    await t.invite(inviter, 'carol@example.com');
    await t.invite(inviter, invitee.email);

    const otherScope = await t.auth.invitations.create({
      session: (await t.user({ email: 'dan@example.com' })).session,
      scope: 'org_2',
      email: invitee.email,
      payload: {},
      meta: meta(),
    });

    expect(otherScope.ok).toBe(true);

    await t.auth.accounts.delete({ userId: inviter.userId, actor: ACTOR });

    expect(await t.store.listByScope(INVITE_SCOPE, t.clock.now())).toEqual([]);

    await t.auth.accounts.delete({ userId: invitee.userId, actor: ACTOR });

    expect(await t.store.listByScope('org_2', t.clock.now())).toEqual([]);
  });

  it('sweeps an invitation to the address that landed after the walk, once the row is gone', async () => {
    const t = invitationApp({ authorize: () => true });
    const inviter = await t.user({ email: 'dan@example.com' });
    const invitee = await t.user({ email: 'bob@example.com' });
    const deleteByEmail = t.store.deleteByEmail.bind(t.store);
    let slipped = false;

    // An invitation to the address written just after the erasure's walk.
    t.store.deleteByEmail = async (email) => {
      await deleteByEmail(email);

      if (slipped) return;

      slipped = true;
      await t.invite(inviter, invitee.email);
    };

    expect(await t.auth.accounts.delete({ userId: invitee.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(slipped).toBe(true);
    expect(await t.store.listByScope(INVITE_SCOPE, t.clock.now())).toEqual([]);
  });

  it('refuses before anything is written when the store cannot delete by address', async () => {
    const store = new MemoryInvitationStore();

    (store as { deleteByEmail?: unknown }).deleteByEmail = undefined;

    const t = invitationApp({ authorize: () => true, store });
    const user = await t.user();

    await expect(t.auth.accounts.delete({ userId: user.userId, actor: ACTOR })).rejects.toThrow(
      AuthConfigError,
    );

    expect((await t.auth.accounts.status(user.userId)).disabled).toBe(false);
    expect(await t.sessionOf(user.token)).not.toBeNull();
  });
});

describe('accounts.delete and the device-code plugin', () => {
  it('a device login the owner approved before the erasure mints nothing after it', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const started = await t.start();

    expect((await t.approve(owner, started.userCode)).ok).toBe(true);

    await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR });

    const polled = await t.poll(started.deviceCode);

    expect(polled.ok).toBe(false);
  });
});

describe('accounts.delete and the membership plugin', () => {
  it('removes every membership of the account', async () => {
    const t = membershipApp();

    await t.member('owner');
    const member = await t.member('member');

    await t.store.addMember({ scope: 'org_2', userId: member.userId, role: 'viewer' });

    expect(await t.auth.accounts.delete({ userId: member.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.listByUser(member.userId)).toEqual([]);

    const removed = t.audit.events.filter((e) => e.type === 'membership.removed');

    expect(removed.map((e) => [e.userId, e.data?.['scope'], e.data?.['target']])).toEqual([
      [member.userId, SCOPE, member.userId],
      [member.userId, 'org_2', member.userId],
    ]);

    expect(removed.map((e) => e.data?.['via'])).toEqual(['account-deleted', 'account-deleted']);
  });

  it('refuses the last admin with last_admin and the scope, writing nothing', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');

    await t.member('member');

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'last_admin',
      scopes: [SCOPE],
    });

    expect((await t.auth.accounts.status(owner.userId)).disabled).toBe(false);
    expect(await t.sessionOf(owner.token)).not.toBeNull();

    expect(t.audit.events.find((e) => e.type === 'account.deletion_refused')).toMatchObject({
      userId: owner.userId,
      reason: 'sole_admin_of_scope',
      data: { actor: ACTOR, scopes: SCOPE },
    });
  });

  it('lets an admin go while another admin stays', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');

    await t.member('admin');

    expect((await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).result).toBe(
      'deleted',
    );
  });

  it('a transfer gives the role to the heir first', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
    expect(await t.store.findMember(SCOPE, owner.userId)).toBeNull();
  });

  it('refuses a transfer to someone outside the scope, or to the account itself', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const stranger = await t.member(null);

    for (const to of [stranger.userId, owner.userId])
      expect(
        await t.auth.accounts.delete({
          userId: owner.userId,
          actor: ACTOR,
          scopes: { [SCOPE]: { action: 'transfer', to } },
        }),
      ).toEqual({ result: 'last_admin', scopes: [SCOPE] });
  });

  it('delete-scope removes every member of the scope', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const other = await t.member('member');

    await t.auth.accounts.delete({
      userId: owner.userId,
      actor: ACTOR,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
    });

    expect(await t.store.listMembers(SCOPE)).toEqual([]);
    expect(await t.store.findMember(SCOPE, other.userId)).toBeNull();
  });

  it('delete-scope ends the other members sessions with revokeSessionsOnChange', async () => {
    const t = membershipApp({ revokeSessionsOnChange: true });
    const owner = await t.member('owner');
    const other = await t.member('member');

    await t.auth.accounts.delete({
      userId: owner.userId,
      actor: ACTOR,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
    });

    expect(await t.sessionOf(other.token)).toBeNull();
  });

  it('a self-service deletion of the last admin is refused with last_admin', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');

    expect(
      await t.auth.accounts.requestDeletion({ session: owner.session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'last_admin', reason: 'sole_admin_of_scope' });

    expect(await t.sessionOf(owner.token)).not.toBeNull();
  });

  it('an admin demoted during the erasure stops it before the user row', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const admin = await t.member('admin');
    const listMembers = t.store.listMembers.bind(t.store);

    // The plan sees the second admin; the other admin is demoted right after.
    t.store.listMembers = async (scope) => {
      const members = await listMembers(scope);

      await t.store.changeRole({
        scope,
        userId: admin.userId,
        from: 'admin',
        to: 'member',
        adminRoles: [],
      });

      return members;
    };

    const failed = await t.auth.accounts
      .delete({ userId: owner.userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect(await t.stores.users.findById(owner.userId)).not.toBeNull();
    expect(await t.store.findMember(SCOPE, owner.userId)).toMatchObject({ role: 'owner' });

    t.store.listMembers = listMembers;

    // The repeat brings the decision the scope now needs, naming the
    // erasure it repeats.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: admin.userId } },
        requestId: (failed as AccountStepError).requestId ?? 'no erasure',
      }),
    ).toEqual({ result: 'deleted' });
  });

  it('refuses before anything is written when the store cannot list a user', async () => {
    const store = new MemoryMembershipStore();

    (store as { listByUser?: unknown }).listByUser = undefined;

    const t = membershipApp({ store });
    const member = await t.member('member');

    await expect(t.auth.accounts.delete({ userId: member.userId, actor: ACTOR })).rejects.toThrow(
      'membership: deleting an account needs a membership store with listByUser',
    );

    expect((await t.auth.accounts.status(member.userId)).disabled).toBe(false);
  });
});
