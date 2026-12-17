// A228: accepting the invitation of a deleted inviter.
//
// An admin invited someone, then their account was deleted (they left, or
// support removed an intruder who had been sending invitations). Whoever
// holds an invitation mail still tries the token: if it still worked, a
// deleted account's decision would keep granting access, and an intruder's
// invitations would outlive the clean-up. With the app's inviter check off
// (`recheckInviter: false`), nothing else would ask whether the inviter
// still exists.
//
// Stopped by: plugins/invitations/index.ts (`onAccountDeleted` deletes the
//   invitations the account sent and those to its address),
//   plugins/invitations/accept.ts (an invitation whose inviter no longer
//   exists is withdrawn and refused with `invalid_token`, whatever
//   `recheckInviter` says, so an invitation the erasure missed is refused
//   too).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { sha256Hex } from '../../src/crypto/hash';
import { invitationApp, SCOPE } from '../invitations/setup';
import { meta } from './support';

const ACTOR = 'support-7';

describe('A228: accepting the invitation of a deleted inviter', () => {
  it('the erasure deletes the invitations the account sent: the token is refused', async () => {
    const t = invitationApp({ authorize: () => true });
    const inviter = await t.user();
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, bob.email);

    await t.auth.accounts.delete({ userId: inviter.userId, actor: ACTOR });

    expect(await t.store.findByHash(sha256Hex(token))).toBeNull();

    expect(
      await t.auth.invitations.accept({ session: bob.session, token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(t.onAccept).not.toHaveBeenCalled();
  });

  it('an invitation the erasure missed is refused once its inviter is gone, with the inviter check off', async () => {
    const t = invitationApp({ recheckInviter: false });
    const inviter = await t.user({ canInvite: true });
    const bob = await t.user({ email: 'bob@example.com' });
    const { token } = await t.invite(inviter, bob.email);

    // The row removed outside accounts.delete, so no hook ran.
    await t.stores.users.deleteUser?.(inviter.userId);

    expect(
      await t.auth.invitations.accept({ session: bob.session, token, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'inviter_deleted' });

    expect(t.onAccept).not.toHaveBeenCalled();
    expect(await t.store.listByScope(SCOPE, t.clock.now())).toEqual([]);
  });
});
