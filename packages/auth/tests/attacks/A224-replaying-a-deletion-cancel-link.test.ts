// A224: replaying or stretching a deletion cancel link.
//
// The owner asked to delete their account and got a link that keeps it,
// valid for the grace period. Whoever reads the mail later (a shared inbox,
// a forwarded message, a mail scanner that follows links) tries to use it:
// open it twice to reopen an account the owner closed again, have a
// scanner's GET spend it before the owner clicks, use it after the period
// to stop a deletion that is due, or after support closed the account, or
// probe it to learn whether an account is pending deletion. Or click it while
// the job is erasing the account: a cancel that answered ok and opened the
// account there would let a sign-in mint a session for a user whose row the
// erasure deletes a moment later.
//
// Stopped by: flows/account-deletion.ts (`cancelDeletion` spends the link
//   with one atomic redeem and reopens the account only with a
//   compare-and-set on the owner's deletion request; an erasure takes the
//   state over first with a reason of its own, so a cancel or
//   `accounts.enable` during it is refused; `inspectDeletionCancel`, for the GET,
//   only peeks; the link expires with the period; a refusal answers
//   `invalid_token` whatever the cause), flows/accounts.ts (support's disable
//   and enable void the link), tokens/one-time-tokens.ts (the token is 256
//   random bits, stored as a hash).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { AccountStepError, type AccountDeletionJob } from '../../src';
import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { cancelToken, graceApp } from '../flows/deletion-setup';
import { meta, PASSWORD } from './support';

const ACTOR = 'support-7';
const DAY = 86_400_000;

async function pending() {
  const t = graceApp();
  const { session } = await t.signedInUser();

  await t.auth.accounts.requestDeletion({ session, meta: meta() });
  await t.auth.flush();

  return { t, userId: session.userId, token: cancelToken(t) };
}

describe('A224: replaying or stretching a deletion cancel link', () => {
  it('the link reopens the account once; a replay is refused like an unknown token', async () => {
    const { t, userId, token } = await pending();

    expect((await t.auth.accounts.cancelDeletion({ token, meta: meta() })).ok).toBe(true);

    // Spent on use: nothing is left in the store to replay.
    expect(
      await t.stores.tokens.findByUser(TOKEN_PURPOSE.accountDeletionCancel, userId),
    ).toBeNull();

    const replay = await t.auth.accounts.cancelDeletion({ token, meta: meta() });
    const unknown = await t.auth.accounts.cancelDeletion({ token: 'f'.repeat(64), meta: meta() });

    expect(replay).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(unknown).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.auth.accounts.status(userId)).disabled).toBe(false);
  });

  it('opening the link (the GET) spends nothing, however often', async () => {
    const { t, userId, token } = await pending();

    for (let i = 0; i < 3; i++)
      expect((await t.auth.accounts.inspectDeletionCancel({ token, meta: meta() })).ok).toBe(true);

    expect((await t.auth.accounts.status(userId)).disabled).toBe(true);
    expect((await t.auth.accounts.cancelDeletion({ token, meta: meta() })).ok).toBe(true);
    expect((await t.auth.accounts.status(userId)).disabled).toBe(false);
  });

  it('the link expires with the grace period, and is gone once the job ran', async () => {
    const { t, userId, token } = await pending();

    t.clock.advance(7 * DAY);

    expect(await t.auth.accounts.inspectDeletionCancel({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(
      await t.auth.jobs.processAccountDeletion(
        t.jobs[0] ?? { userId, deleteAt: 0, requestId: 'none' },
      ),
    ).toEqual({
      result: 'deleted',
    });

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });
  });

  it('support closing the account voids the link: it cannot reopen it', async () => {
    const { t, userId, token } = await pending();

    await t.auth.accounts.disable({ userId, reason: 'fraud', actor: ACTOR });

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect((await t.auth.accounts.status(userId)).disabled).toBe(true);
  });

  it('the store holds a hash of the link, never the link', async () => {
    const { t, userId, token } = await pending();
    const stored = await t.stores.tokens.findByUser(TOKEN_PURPOSE.accountDeletionCancel, userId);

    expect(token).toMatch(/^[0-9a-f]{64}$/u);
    expect(stored?.hash).not.toBe(token);
    expect(JSON.stringify(stored)).not.toContain(token);
  });

  it('a click while an erasure is under way is refused and opens nothing', async () => {
    const { t, userId, token } = await pending();
    const bumpEpoch = t.stores.sessions.bumpEpoch.bind(t.stores.sessions);
    const during: unknown[] = [];

    // The erasure has begun and is between its steps when the owner clicks,
    // support tries to open the account, and a sign-in comes in.
    t.stores.sessions.bumpEpoch = async (id) => {
      during.push(
        await t.auth.accounts.cancelDeletion({ token, meta: meta() }),
        (await t.auth.accounts.enable({ userId, actor: ACTOR })).result,
        (await t.auth.login({ email: 'ada@example.com', password: PASSWORD, meta: meta() })).ok,
        (await t.auth.accounts.status(userId)).disabled,
      );

      return bumpEpoch(id);
    };

    // Support erases it during the grace period, while the link is still valid.
    expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({ result: 'deleted' });

    expect(during).toEqual([
      expect.objectContaining({ ok: false, code: 'invalid_token', reason: 'deletion_not_pending' }),
      'deletion_in_progress',
      false,
      true,
    ]);

    expect(t.audit.types()).not.toContain('account.deletion_cancelled');
  });

  it('an erasure that stopped halfway stays closed until a repeat finishes it', async () => {
    const { t, userId, token } = await pending();
    const bumpEpoch = t.stores.sessions.bumpEpoch.bind(t.stores.sessions);
    let down = true;

    t.stores.sessions.bumpEpoch = async (id) => {
      if (down) throw new Error('sessions down');

      return bumpEpoch(id);
    };

    const failed: unknown = await t.auth.accounts
      .delete({ userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect(failed).toBeInstanceOf(AccountStepError);

    expect((await t.stores.users.findDisabled(userId))?.reason).toBe('deletion');

    expect(await t.auth.accounts.enable({ userId, actor: ACTOR })).toEqual({
      result: 'deletion_in_progress',
    });

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    // Support's erasure has an id of its own: the request's job, with the
    // request's decisions, never finishes it, nor does a job carrying
    // support's id. Support's repeat does.
    down = false;

    expect(await t.auth.jobs.processAccountDeletion(t.jobs[0] as AccountDeletionJob)).toEqual({
      result: 'not_pending',
    });

    expect(
      await t.auth.jobs.processAccountDeletion({
        userId,
        deleteAt: 0,
        requestId: (failed as AccountStepError).requestId as string,
      }),
    ).toEqual({ result: 'not_pending' });

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR })).toEqual({ result: 'deleted' });
  });
});
