// A226: deleting the last admin of a scope.
//
// An organisation's only admin deletes their account (or support deletes it,
// or two admins delete theirs at the same moment, or the other admin leaves
// during a grace period). If the erasure simply removed the membership, the
// organisation would be left with members and data but no one who can manage
// it; an attacker holding an admin's session could orphan a scope on purpose.
//
// Stopped by: plugins/membership/deletion.ts and plugins/membership/index.ts
//   (`beforeAccountDeletion` names every scope the account is the last admin
//   of, before anything is written; the erasure removes each membership with
//   the guarded write, which refuses the last admin of a scope even when two
//   erasures race), flows/account-deletion.ts (a named scope refuses the
//   deletion with `last_admin` unless the app passed a decision for it: give
//   the role to another member, or delete the scope; the job asks again
//   when the period ends).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { AccountStepError } from '../../src';
import { MemoryMembershipStore } from '../../src/testing';
import { graceApp } from '../flows/deletion-setup';
import { membershipApp, SCOPE } from '../membership/setup';
import { membership } from '../../src/plugins/membership';
import { meta } from './support';

const ACTOR = 'support-7';
const DAY = 86_400_000;

describe('A226: deleting the last admin of a scope', () => {
  it('support and the owner are both refused for the only admin, and nothing is written', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');

    await t.member('member');

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'last_admin',
      scopes: [SCOPE],
    });

    expect(
      await t.auth.accounts.requestDeletion({ session: owner.session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'last_admin' });

    expect(await t.sessionOf(owner.token)).not.toBeNull();
    expect((await t.auth.accounts.status(owner.userId)).disabled).toBe(false);
    expect(await t.store.findMember(SCOPE, owner.userId)).toMatchObject({ role: 'owner' });
  });

  it('two admins deleted at the same moment: one goes, the scope keeps the other', async () => {
    const t = membershipApp();
    const first = await t.member('owner');
    const second = await t.member('admin');

    const results = await Promise.allSettled([
      t.auth.accounts.delete({ userId: first.userId, actor: ACTOR }),
      t.auth.accounts.delete({ userId: second.userId, actor: ACTOR }),
    ]);

    const deleted = results.filter((r) => r.status === 'fulfilled' && r.value.result === 'deleted');

    const stopped = results.filter(
      (r) => r.status === 'rejected' && r.reason instanceof AccountStepError,
    );

    expect([deleted.length, stopped.length]).toEqual([1, 1]);

    const admins = (await t.store.listMembers(SCOPE)).filter((m) =>
      ['owner', 'admin'].includes(m.role),
    );

    expect(admins).toHaveLength(1);
    expect(await t.stores.users.findById(admins[0]?.userId ?? '')).not.toBeNull();
  });

  it('the job refuses an account that became the last admin during the grace period', async () => {
    const store = new MemoryMembershipStore();
    const t = graceApp({ plugins: [membership({ store, adminRoles: ['owner', 'admin'] })] });
    const owner = await t.signedInUser('owner@example.com');
    const admin = await t.signedInUser('admin@example.com');

    await store.addMember({ scope: SCOPE, userId: owner.session.userId, role: 'owner' });
    await store.addMember({ scope: SCOPE, userId: admin.session.userId, role: 'admin' });

    expect(
      (await t.auth.accounts.requestDeletion({ session: owner.session, meta: meta() })).ok,
    ).toBe(true);

    // The other admin leaves while the deletion is pending.
    await store.removeMember({
      scope: SCOPE,
      userId: admin.session.userId,
      from: 'admin',
      adminRoles: ['owner', 'admin'],
    });

    t.clock.advance(7 * DAY);

    expect(
      await t.auth.jobs.processAccountDeletion(t.jobs[0] ?? { userId: '', deleteAt: 0 }),
    ).toEqual({ result: 'last_admin', scopes: [SCOPE] });

    expect(await t.stores.users.findById(owner.session.userId)).not.toBeNull();
    expect(await store.findMember(SCOPE, owner.session.userId)).toMatchObject({ role: 'owner' });
  });
});
