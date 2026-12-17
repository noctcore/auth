// A224: replaying or stretching a deletion cancel link.
//
// The owner asked to delete their account and got a link that keeps it,
// valid for the grace period. Whoever reads the mail later (a shared inbox,
// a forwarded message, a mail scanner that follows links) tries to use it:
// open it twice to reopen an account the owner closed again, have a
// scanner's GET spend it before the owner clicks, use it after the period
// to stop a deletion that is due, or after support closed the account, or
// probe it to learn whether an account is pending deletion.
//
// Stopped by: flows/account-deletion.ts (`cancelDeletion` spends the link
//   with one atomic redeem and reopens the account only while the state is
//   still the owner's deletion request; `inspectDeletionCancel`, for the GET,
//   only peeks; the link expires with the period; a refusal answers
//   `invalid_token` whatever the cause), flows/accounts.ts (support's disable
//   and enable void the link), tokens/one-time-tokens.ts (the token is 256
//   random bits, stored as a hash).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { cancelToken, graceApp } from '../flows/deletion-setup';
import { meta } from './support';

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

    expect(await t.auth.jobs.processAccountDeletion(t.jobs[0] ?? { userId, deleteAt: 0 })).toEqual({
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
});
