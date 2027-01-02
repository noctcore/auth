// A242: learning whether an account exists from an export.
//
// The owner's export door takes a session, not a user id, but a plain
// JavaScript caller or a route that builds the session object from the
// request can hand it anything: a session object naming another user's id,
// or one naming an id nobody has. If the answers differ, the door tells its
// caller which user ids are real; if it reads the id it was handed, it hands
// over another user's data. And a session whose user row went (a row
// removed outside the flows, a store without the disabled state) must not
// answer with a shape that tells it apart from an empty account.
//
// Stopped by: flows/account-export.ts (`exportOwnData` reads the session
//   through `requireActingSession`, which reads it again from the store by
//   its id and refuses one whose stored user is not the one named, the same
//   answer for a real user and an unknown one; a live session whose user row
//   is gone gets the document of an empty account, every key there and
//   nothing in them). Only `exportData`, the support door, answers `missing`
//   for an unknown user id: it is an admin call that trusts its caller.
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import type { StoredSession } from '../../src/ports/stores';
import { exportApp } from '../flows/export-setup';
import { meta } from '../flows/setup';

type Session = StoredSession<Record<string, never>>;

/** The key paths of a document, arrays read as their first entry or nothing. */
function keyPaths(value: unknown, path = '$'): string[] {
  if (Array.isArray(value)) return [`${path}[]`];
  if (typeof value !== 'object' || value === null) return [path];

  return Object.entries(value).flatMap(([name, entry]) => keyPaths(entry, `${path}.${name}`));
}

describe('A242: learning whether an account exists from an export', () => {
  it('a session object naming a real user or an unknown one gets the same refusal', async () => {
    const t = await exportApp();
    const victim = await t.enrolledEverywhere();
    const attacker = await t.signedInUser('mallory@example.com');

    const forged = (userId: string): Session => ({ ...attacker.session, userId });

    const real = await t.auth.accounts.exportOwnData({
      session: forged(victim.userId),
      meta: meta(),
    });

    const unknown = await t.auth.accounts.exportOwnData({
      session: forged('user_nobody_has'),
      meta: meta(),
    });

    const made = await t.auth.accounts.exportOwnData({
      session: { ...victim.session, id: 'a'.repeat(64) },
      meta: meta(),
    });

    expect(real).toEqual({ ok: false, code: 'session_expired', reason: 'session_not_active' });
    expect(unknown).toEqual(real);
    expect(made).toEqual(real);

    // The refusals are audited alike, under no user id.
    const refused = t.audit.events.filter((e) => e.type === 'account.export_refused');

    expect(refused.map(({ type, userId, reason }) => ({ type, userId, reason }))).toEqual([
      { type: 'account.export_refused', userId: undefined, reason: 'session_not_active' },
      { type: 'account.export_refused', userId: undefined, reason: 'session_not_active' },
      { type: 'account.export_refused', userId: undefined, reason: 'session_not_active' },
    ]);

    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('a live session whose user row is gone gets the keys of an empty account, and none of its data', async () => {
    const t = await exportApp();
    const gone = await t.enrolledEverywhere();
    const empty = await t.signedInUser('grace@example.com');
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => (id === gone.userId ? null : findById(id));

    const fromGone = await t.auth.accounts.exportOwnData({ session: gone.session, meta: meta() });
    const fromEmpty = await t.auth.accounts.exportOwnData({ session: empty.session, meta: meta() });

    if (!fromGone.ok || !fromEmpty.ok) throw new Error('no export');

    expect(keyPaths(fromGone.value)).toEqual(keyPaths(fromEmpty.value));

    // What the stores still hold for the account stays in them.
    expect(fromGone.value).toMatchObject({
      profile: { email: null, emailVerified: false },
      sessions: [],
      pendingActions: [],
      twoFactor: { enrolled: false, trustedDevices: [] },
      providerAccounts: [],
      apiKeys: [],
      memberships: [],
      invitations: { sent: [], received: [] },
      audit: { events: [] },
    });

    expect((await t.stores.keys.listByUser(gone.userId)).length).toBe(1);
  });

  it('the support door, an admin call, answers missing for an unknown id', async () => {
    const t = await exportApp();

    expect(await t.auth.accounts.exportData({ userId: 'user_nobody_has' })).toEqual({
      result: 'missing',
    });
  });
});
