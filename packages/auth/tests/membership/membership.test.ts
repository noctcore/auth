import { isStorableText } from '../../src/shared/text';
import { describe, expect, it, vi } from 'vitest';

import {
  membership,
  MEMBERSHIP_REVOCATION,
  type ManageContext,
} from '../../src/plugins/membership';
import type { MembershipStore } from '../../src/ports/membership';
import { membershipStoreConformance, MemoryMembershipStore } from '../../src/testing';
import { setup } from '../flows/setup';
import { acting, membershipApp, meta, PASSWORD, SCOPE } from './setup';

describe('membership options', () => {
  const store = new MemoryMembershipStore();

  it('refuses a missing store and an empty or malformed admin role list', () => {
    expect(() => membership({ store: undefined as never, adminRoles: ['admin'] })).toThrow(
      'membership: store is required',
    );

    for (const adminRoles of [[], [''], [42], [['admin']], ['admin', ''], 'admin', undefined])
      expect(() => membership({ store, adminRoles: adminRoles as never })).toThrow(
        'membership: adminRoles must list at least one role',
      );
  });

  it('refuses a revokeSessionsOnChange that is not true or false', () => {
    for (const value of ['true', 'false', 1])
      expect(() =>
        membership({ store, adminRoles: ['admin'], revokeSessionsOnChange: value as never }),
      ).toThrow('membership: revokeSessionsOnChange must be true or false');

    expect(() =>
      membership({ store, adminRoles: ['admin'], revokeSessionsOnChange: true }),
    ).not.toThrow();
  });

  it('binds one plugin instance to one createAuth', () => {
    const plugin = membership({ store, adminRoles: ['admin'] });

    setup({ plugins: [plugin] });

    expect(() => setup({ plugins: [plugin] })).toThrow(
      'membership: one plugin instance per createAuth',
    );
  });
});

describe('membership add', () => {
  it('refuses a user whose account is being deleted, and only after canManage allowed the add', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const plain = await t.member('member');
    const pending = await t.member(null);
    const erasing = await t.member(null);
    const gone = await t.member(null);

    await t.stores.users.disableAccount(pending.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion_requested',
      actor: 'self',
    });

    await t.stores.users.disableAccount(erasing.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion',
      actor: 'support-7',
    });

    // An actor canManage refuses learns nothing about the account.
    expect(
      await t.auth.membership.add({ ...acting(plain, pending), role: 'member' }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'not_allowed' });

    for (const target of [pending, erasing])
      expect(
        await t.auth.membership.add({ ...acting(admin, target), role: 'member' }),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'target_being_deleted' });

    expect(await t.store.listMembers(SCOPE)).toHaveLength(2);

    // A user id the store does not hold, and an account the app closed for
    // its own reasons, are the app's call: both are added.
    await t.stores.users.deleteUser(gone.userId);
    expect((await t.auth.membership.add({ ...acting(admin, gone), role: 'member' })).ok).toBe(true);

    const banned = await t.member(null);

    await t.auth.accounts.disable({ userId: banned.userId, reason: 'banned' });

    expect((await t.auth.membership.add({ ...acting(admin, banned), role: 'member' })).ok).toBe(
      true,
    );
  });

  it('on a user store without the disabled state, adds anyone canManage allows', async () => {
    const t = membershipApp();
    const users = t.stores.users as unknown as Record<string, unknown>;

    for (const name of ['findDisabled', 'disableAccount', 'enableAccount', 'transitionDisabled'])
      users[name] = undefined;

    const admin = await t.member('admin');
    const target = await t.member(null);

    expect((await t.auth.membership.add({ ...acting(admin, target), role: 'member' })).ok).toBe(
      true,
    );
  });

  it('adds a member and audits it without revoking anything', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const newcomer = await t.member(null);
    const added = await t.auth.membership.add({ ...acting(admin, newcomer), role: 'member' });

    expect(added).toEqual({
      ok: true,
      value: { scope: SCOPE, userId: newcomer.userId, role: 'member' },
    });

    expect(await t.sessionOf(newcomer.token)).not.toBeNull();

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'membership.added',
      userId: admin.userId,
      data: { scope: SCOPE, target: newcomer.userId, to: 'member' },
    });
  });

  it('refuses an existing member, an empty role and a non-admin actor', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const plain = await t.member('member');
    const outsider = await t.member(null);

    expect(await t.auth.membership.add({ ...acting(admin, plain), role: 'admin' })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'already_member',
    });

    for (const role of ['', 7])
      expect(
        await t.auth.membership.add({ ...acting(admin, outsider), role: role as never }),
      ).toMatchObject({ code: 'forbidden', reason: 'invalid_role' });

    expect(
      await t.auth.membership.add({ ...acting(plain, outsider), role: 'member' }),
    ).toMatchObject({ code: 'forbidden', reason: 'not_allowed' });

    expect(await t.store.findMember(SCOPE, outsider.userId)).toBeNull();
  });

  it('refuses when the store says the user was added meanwhile', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const outsider = await t.member(null);

    vi.spyOn(t.store, 'addMember').mockResolvedValueOnce(false);

    expect(
      await t.auth.membership.add({ ...acting(admin, outsider), role: 'member' }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'already_member' });
  });
});

describe('membership changeRole', () => {
  it('changes the role and keeps every session by default', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');
    const changed = await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' });

    expect(changed.ok).toBe(true);
    expect((await t.store.findMember(SCOPE, target.userId))?.role).toBe('admin');
    expect(await t.sessionOf(target.token)).not.toBeNull();
    expect(t.audit.types()).not.toContain('sessions.revoked');
  });

  it('with revokeSessionsOnChange, revokes the member before and after the write and keeps the actor signed in', async () => {
    const revoked: Array<{ userId: string; reason: string; scope: string | undefined }> = [];

    const t = membershipApp(
      { revokeSessionsOnChange: true },
      {
        hooks: {
          onSessionsRevoked: ({ userId, reason, scope }) =>
            void revoked.push({ userId, reason, scope }),
        },
      },
    );

    const admin = await t.member('admin');
    const target = await t.member('member');
    const changed = await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' });

    expect(changed).toEqual({
      ok: true,
      value: { scope: SCOPE, userId: target.userId, role: 'admin' },
    });

    expect((await t.store.findMember(SCOPE, target.userId))?.role).toBe('admin');
    expect(await t.sessionOf(target.token)).toBeNull();
    expect(await t.sessionOf(admin.token)).not.toBeNull();

    expect(revoked).toEqual([
      { userId: target.userId, reason: 'membership-changed', scope: SCOPE },
      { userId: target.userId, reason: 'membership-changed', scope: SCOPE },
    ]);

    expect(MEMBERSHIP_REVOCATION).toBe('membership-changed');

    expect(t.audit.events.at(-1)).toEqual({
      type: 'membership.role_changed',
      userId: admin.userId,
      data: { scope: SCOPE, target: target.userId, from: 'member', to: 'admin' },
      meta: meta(),
    });
  });

  it('writes and revokes nothing for the role the member already holds', async () => {
    const t = membershipApp({ revokeSessionsOnChange: true });
    const admin = await t.member('admin');
    const target = await t.member('member');
    const write = vi.spyOn(t.store, 'changeRole');
    const same = await t.auth.membership.changeRole({ ...acting(admin, target), role: 'member' });

    expect(same).toEqual({
      ok: true,
      value: { scope: SCOPE, userId: target.userId, role: 'member' },
    });

    expect(write).not.toHaveBeenCalled();
    expect(await t.sessionOf(target.token)).not.toBeNull();
    expect(t.audit.types()).not.toContain('membership.role_changed');
  });

  it('refuses to demote the last admin and revokes nothing', async () => {
    const t = membershipApp({ canManage: () => true });
    const lone = await t.member('owner');
    const helper = await t.member('member');
    const demoted = await t.auth.membership.changeRole({ ...acting(helper, lone), role: 'member' });

    expect(demoted).toEqual({ ok: false, code: 'last_admin', reason: 'would_remove_last_admin' });
    expect(await t.sessionOf(lone.token)).not.toBeNull();

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'membership.refused',
      reason: 'would_remove_last_admin',
      data: { scope: SCOPE, target: lone.userId, action: 'change-role' },
    });
  });

  it('refuses a target that is not a member or whose role changed meanwhile', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');
    const outsider = await t.member(null);

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, outsider), role: 'admin' }),
    ).toMatchObject({ code: 'forbidden', reason: 'target_missing' });

    vi.spyOn(t.store, 'changeRole').mockResolvedValueOnce('stale');

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).toMatchObject({ code: 'forbidden', reason: 'target_changed' });

    vi.spyOn(t.store, 'changeRole').mockResolvedValueOnce('missing');

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).toMatchObject({ code: 'forbidden', reason: 'target_missing' });

    expect(await t.sessionOf(target.token)).not.toBeNull();
  });

  it('asks canManage with what the store holds', async () => {
    const canManage = vi.fn(() => false);
    const t = membershipApp({ canManage });
    const admin = await t.member('admin');
    const target = await t.member('member');

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'owner' }),
    ).toMatchObject({ code: 'forbidden', reason: 'not_allowed' });

    expect(canManage).toHaveBeenCalledWith({
      actor: { scope: SCOPE, userId: admin.userId, role: 'admin' },
      action: 'change-role',
      userId: target.userId,
      from: 'member',
      to: 'owner',
    });
  });
});

describe('membership remove', () => {
  it('removes the member, and revokes its sessions only with revokeSessionsOnChange', async () => {
    const quiet = membershipApp();
    const keeper = await quiet.member('admin');
    const kept = await quiet.member('member');

    expect((await quiet.auth.membership.remove(acting(keeper, kept))).ok).toBe(true);
    expect(await quiet.sessionOf(kept.token)).not.toBeNull();

    const t = membershipApp({ revokeSessionsOnChange: true });
    const admin = await t.member('admin');
    const target = await t.member('admin');

    expect(await t.auth.membership.remove(acting(admin, target))).toEqual({
      ok: true,
      value: undefined,
    });

    expect(await t.store.findMember(SCOPE, target.userId)).toBeNull();
    expect(await t.sessionOf(target.token)).toBeNull();

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'membership.removed',
      userId: admin.userId,
      data: { scope: SCOPE, target: target.userId, from: 'admin' },
    });
  });

  it('refuses to remove the last admin, or a member the store lost meanwhile', async () => {
    const t = membershipApp({ canManage: () => true });
    const lone = await t.member('admin');
    const plain = await t.member('member');

    expect(await t.auth.membership.remove(acting(plain, lone))).toMatchObject({
      code: 'last_admin',
    });

    vi.spyOn(t.store, 'removeMember').mockResolvedValueOnce('missing');

    expect(await t.auth.membership.remove(acting(lone, plain))).toMatchObject({
      code: 'forbidden',
      reason: 'target_missing',
    });

    expect(await t.sessionOf(lone.token)).not.toBeNull();
    expect(await t.sessionOf(plain.token)).not.toBeNull();
  });
});

describe('membership checks', () => {
  it('never asks canManage about a target that is missing, or already a member when adding', async () => {
    const canManage = vi.fn(() => true);
    const t = membershipApp({ canManage });
    const admin = await t.member('admin');
    const plain = await t.member('member');
    const outsider = await t.member(null);

    expect(await t.auth.membership.add({ ...acting(admin, plain), role: 'admin' })).toMatchObject({
      reason: 'already_member',
    });

    expect(await t.auth.membership.remove(acting(admin, outsider))).toMatchObject({
      reason: 'target_missing',
    });

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, outsider), role: 'admin' }),
    ).toMatchObject({ reason: 'target_missing' });

    expect(canManage).not.toHaveBeenCalled();
  });

  it('names the action in canManage and in every refusal row', async () => {
    const canManage = vi.fn((_context: ManageContext) => false);
    const t = membershipApp({ canManage });
    const admin = await t.member('admin');
    const plain = await t.member('member');
    const outsider = await t.member(null);

    await t.auth.membership.remove(acting(admin, plain));
    await t.auth.membership.add({ ...acting(admin, outsider), role: 'member' });

    expect(canManage.mock.calls.map(([context]) => context)).toEqual([
      {
        actor: { scope: SCOPE, userId: admin.userId, role: 'admin' },
        action: 'remove',
        userId: plain.userId,
        from: 'member',
        to: undefined,
      },
      {
        actor: { scope: SCOPE, userId: admin.userId, role: 'admin' },
        action: 'add',
        userId: outsider.userId,
        from: undefined,
        to: 'member',
      },
    ]);

    const actions = () =>
      t.audit.events.filter((e) => e.type === 'membership.refused').map((e) => e.data?.['action']);

    expect(actions()).toEqual(['remove', 'add']);

    canManage.mockReturnValue(true);
    vi.spyOn(t.store, 'addMember').mockResolvedValueOnce(false);
    vi.spyOn(t.store, 'removeMember').mockResolvedValueOnce('stale');
    await t.auth.membership.add({ ...acting(admin, outsider), role: 'member' });
    await t.auth.membership.remove(acting(admin, plain));

    expect(actions()).toEqual(['remove', 'add', 'add', 'remove']);
  });
});

describe('membership guards fail closed', () => {
  it('refuses when the member lookup or canManage throws, and logs no membership data', async () => {
    const errors: Array<{ message: string; context: unknown }> = [];

    const logger = {
      debug: () => undefined,
      info: () => undefined,
      warn: () => undefined,
      error: (message: string, context?: unknown) => void errors.push({ message, context }),
    };

    let throwing = false;

    const t = membershipApp(
      {
        canManage: () => {
          if (throwing) throw new Error('policy service down');

          return true;
        },
      },
      { logger },
    );

    const admin = await t.member('admin');
    const target = await t.member('member');

    throwing = true;

    expect(
      await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).toMatchObject({ code: 'forbidden', reason: 'check_failed' });

    throwing = false;
    vi.spyOn(t.store, 'findMember').mockRejectedValueOnce(new Error('database down'));

    expect(await t.auth.membership.remove(acting(admin, target))).toMatchObject({
      code: 'forbidden',
      reason: 'check_failed',
    });

    expect(errors).toHaveLength(2);

    expect(errors[0]).toMatchObject({
      message: 'Membership check failed',
      context: { action: 'change-role', userId: admin.userId },
    });

    expect(JSON.stringify(errors)).not.toContain('@example.com');
    expect((await t.store.findMember(SCOPE, target.userId))?.role).toBe('member');
  });

  it('refuses an actor who is not a member of the scope', async () => {
    const t = membershipApp();
    const elsewhere = await t.member('admin', 'org_2');
    const target = await t.member('member');

    expect(await t.auth.membership.remove(acting(elsewhere, target))).toMatchObject({
      code: 'forbidden',
      reason: 'actor_not_member',
    });
  });
});

describe('membership store conformance suite', () => {
  /** Checks and writes in two steps, with an await between: the race the suite must catch. */
  class RacyStore extends MemoryMembershipStore {
    override async changeRole(input: Parameters<MembershipStore['changeRole']>[0]) {
      const others = (await this.listMembers(input.scope)).filter(
        (m) => m.userId !== input.userId && input.adminRoles.includes(m.role),
      );

      await new Promise((resolve) => setTimeout(resolve, 1));

      if (others.length === 0 && !input.adminRoles.includes(input.to)) return 'last_admin';

      return super.changeRole({ ...input, adminRoles: [] });
    }
  }

  it('catches a store whose last-admin check is not atomic', async () => {
    const racing = membershipStoreConformance(new RacyStore()).find((c) =>
      c.name.startsWith('leaves one admin when two admins demote'),
    );

    await expect(racing?.run()).rejects.toThrow();
  });
});

describe('membership acting session', () => {
  it('refuses a session that is no longer live, or that belongs to someone else', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');
    const other = await t.member('member');

    await t.auth.logout({ token: admin.token, meta: meta() });

    expect(await t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' })).toEqual(
      { ok: false, code: 'session_expired', reason: 'session_not_live' },
    );

    const fresh = await t.auth.login({ email: admin.email, password: PASSWORD, meta: meta() });

    if (!fresh.ok || fresh.value.kind !== 'session') throw new Error('login failed');

    const borrowed = { ...fresh.value.session.session, userId: other.userId };

    expect(
      await t.auth.membership.remove({ ...acting({ session: borrowed }, target) }),
    ).toMatchObject({ code: 'session_expired', reason: 'session_not_live' });

    expect((await t.store.findMember(SCOPE, target.userId))?.role).toBe('member');

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'membership.refused',
      reason: 'session_not_live',
      data: { action: 'remove' },
    });
  });
});

describe('membership revocation order', () => {
  it('signs the member out even when the store then refuses the change', async () => {
    const t = membershipApp({ revokeSessionsOnChange: true, canManage: () => true });
    const actor = await t.member('member');
    const soleAdmin = await t.member('admin');

    expect(await t.auth.membership.remove(acting(actor, soleAdmin))).toMatchObject({
      ok: false,
      code: 'last_admin',
    });

    expect((await t.store.findMember(SCOPE, soleAdmin.userId))?.role).toBe('admin');
    expect(await t.sessionOf(soleAdmin.token)).toBeNull();
  });

  it('writes nothing when the revocation before the write fails', async () => {
    const t = membershipApp({ revokeSessionsOnChange: true });
    const admin = await t.member('admin');
    const target = await t.member('member');

    vi.spyOn(t.auth.context, 'revokeAllSessions').mockRejectedValueOnce(new Error('redis down'));

    await expect(
      t.auth.membership.changeRole({ ...acting(admin, target), role: 'admin' }),
    ).rejects.toThrow('redis down');

    expect((await t.store.findMember(SCOPE, target.userId))?.role).toBe('member');
  });

  it('keeps the change and throws when the revocation after the write fails', async () => {
    const t = membershipApp({ revokeSessionsOnChange: true });
    const admin = await t.member('admin');
    const target = await t.member('member');
    const real = t.auth.context.revokeAllSessions.bind(t.auth.context);

    vi.spyOn(t.auth.context, 'revokeAllSessions')
      .mockImplementationOnce(real)
      .mockRejectedValueOnce(new Error('redis down'));

    await expect(t.auth.membership.remove(acting(admin, target))).rejects.toThrow('redis down');
    expect(await t.store.findMember(SCOPE, target.userId)).toBeNull();
    // The first bump already ended every session the member held before the change.
    expect(await t.sessionOf(target.token)).toBeNull();
  });
});

describe('membership text a database cannot hold', () => {
  it('refuses a NUL or a lone surrogate in the scope, the user id or the role before the store', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');
    const find = vi.spyOn(t.store, 'findMember');

    for (const [input, reason] of [
      [{ scope: 'org\u0000' }, 'invalid_target'],
      [{ scope: 'org\uD800' }, 'invalid_target'],
      [{ userId: 'user\uDC00' }, 'invalid_target'],
      [{ role: 'mem\u0000ber' }, 'invalid_role'],
      [{ role: '\uD800' }, 'invalid_role'],
    ] as const)
      expect(
        await t.auth.membership.changeRole({ ...acting(admin, target), role: 'member', ...input }),
      ).toEqual({ ok: false, code: 'forbidden', reason });

    expect(find).not.toHaveBeenCalled();
  });

  it('writes the refusal row with the scope and target as text a jsonb sink can hold', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    const before = t.audit.events.length;

    for (const [input, row] of [
      [{ scope: 'org\uD800x' }, { scope: 'org\uFFFDx', target: target.userId }],
      [{ scope: 'org\u0000' }, { scope: 'org\uFFFD', target: target.userId }],
      [{ userId: 'user\uDC00' }, { scope: SCOPE, target: 'user\uFFFD' }],
    ] as const) {
      expect(
        await t.auth.membership.changeRole({ ...acting(admin, target), role: 'member', ...input }),
      ).toEqual({ ok: false, code: 'forbidden', reason: 'invalid_target' });

      expect(t.audit.events.at(-1)).toMatchObject({
        type: 'membership.refused',
        reason: 'invalid_target',
        data: row,
      });
    }

    for (const flow of ['add', 'remove'] as const)
      expect(
        await t.auth.membership[flow]({
          ...acting(admin, target),
          role: 'member',
          scope: 'org\uD800',
        }),
      ).toEqual({ ok: false, code: 'forbidden', reason: 'invalid_target' });

    const written = t.audit.events.slice(before);

    expect(written).toHaveLength(5);

    for (const event of written) expect(isStorableText(JSON.stringify(event))).toBe(true);
  });

  it('refuses a scope or user id that is not a string with a typed failure, never a throw', async () => {
    const t = membershipApp();
    const admin = await t.member('admin');
    const target = await t.member('member');

    for (const flow of ['changeRole', 'add', 'remove'] as const)
      for (const input of [
        { scope: 7 as never },
        { scope: null as never },
        { scope: undefined as never },
        { userId: 42 as never },
      ]) {
        const before = t.audit.events.length;

        expect(
          await t.auth.membership[flow]({ ...acting(admin, target), role: 'member', ...input }),
        ).toEqual({ ok: false, code: 'forbidden', reason: 'invalid_target' });

        const row = t.audit.events.slice(before).at(-1);

        expect(row).toMatchObject({ type: 'membership.refused', reason: 'invalid_target' });
        expect(JSON.stringify(row?.data)).toContain('[non-string]');
      }
  });
});
