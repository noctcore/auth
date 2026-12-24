// A225: taking the address of an account pending deletion.
//
// The owner asked to delete their account with a grace period, so it is
// closed but not gone. An attacker who watches for that (or who caused it
// with a stolen session) signs up with the same address during the period:
// if the address were free, the attacker would own an account at the
// victim's address, reached by the victim's password reset mails and
// invitations, and the owner could no longer keep their account with the
// cancel link. The sign-up answer must also not tell the attacker that the
// account is pending deletion.
//
// Stopped by: flows/account-deletion.ts (with a grace period the request
//   only disables the account; the row, and with it the address, stays until
//   the job erases it), flows/register.ts (a taken address, disabled or not,
//   gets the answer a new one gets and no account is made).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { cancelToken, graceApp } from '../flows/deletion-setup';
import { EMAIL, meta, NEW_PASSWORD, PASSWORD } from './support';

const DAY = 86_400_000;

describe('A225: taking the address of an account pending deletion', () => {
  it('a sign-up during the grace period makes no account, and answers like any address', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.requestDeletion({ session, meta: meta() });

    const taken = await t.auth.register({ email: EMAIL, password: NEW_PASSWORD, meta: meta() });

    const fresh = await t.auth.register({
      email: 'new@example.com',
      password: NEW_PASSWORD,
      meta: meta(),
    });

    expect(taken).toEqual(fresh);
    expect((await t.stores.users.findCredentialByEmail(EMAIL as never))?.id).toBe(session.userId);

    // The owner keeps the account and the address with the cancel link.
    await t.auth.flush();

    expect((await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() })).ok).toBe(
      true,
    );

    expect((await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).ok).toBe(true);

    expect((await t.auth.login({ email: EMAIL, password: NEW_PASSWORD, meta: meta() })).ok).toBe(
      false,
    );
  });

  it('the address is free only once the job erased the account', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    t.clock.advance(7 * DAY);

    expect(
      await t.auth.jobs.processAccountDeletion(
        t.jobs[0] ?? { userId: '', deleteAt: 0, requestId: 'none' },
      ),
    ).toEqual({ result: 'deleted' });

    expect((await t.auth.register({ email: EMAIL, password: NEW_PASSWORD, meta: meta() })).ok).toBe(
      true,
    );

    expect((await t.stores.users.findCredentialByEmail(EMAIL as never))?.id).not.toBe(
      session.userId,
    );
  });
});
