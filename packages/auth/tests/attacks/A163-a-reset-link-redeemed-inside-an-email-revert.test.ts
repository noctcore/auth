// A163: a reset link redeemed inside an email revert.
//
// An intruder holding the owner's session moves the account to their address
// and asks for a password reset there. The owner clicks the revert link. The
// revert removes the password in its address write, then ends the sessions,
// runs `secureAccount` and only then voids the reset links. A reset link
// redeemed in that window would set the intruder's password on an account the
// revert has just cleared, and the revert would still answer ok. On a retry
// of a run whose token sweep failed (A158), the intruder holds such a link
// already and only needs to time it. No sweep can close this alone: a reset
// job that looked the account up at the intruder's address before the write
// can mint its link after any sweep (even after the revert finished) and mail
// it to the intruder.
//
// Stopped by: flows/password-reset.ts (every reset link, code and ticket
//   names the address it was mailed to and is refused once the account has
//   left it), flows/settings.ts (`resetAddressRefusal`), flows/email-change.ts
//   (`restoreAddress` also voids the reset, verification and change tokens
//   before every address write, as defence in depth).
// Learn: Email change (/auth/learn/email-change/)
import { describe, expect, it, vi } from 'vitest';

import { changed, tokenOf } from '../flows/email-change-support';
import { meta, NEW_PASSWORD, setup, settled } from '../flows/setup';

const quiet = { warn: () => undefined, error: () => undefined };

type App = ReturnType<typeof setup>;

/** The intruder asks for a reset at the address the account names now; resolves to the link. */
async function requestReset(t: App, email: string): Promise<string> {
  await t.auth.requestPasswordReset({ email, meta: meta() });
  await settled();

  return tokenOf(t.mailer.last('password-reset')?.url);
}

/** Runs `during` right after the next address write commits, before the revert goes on. */
function afterNextWrite(t: App, during: () => Promise<void>) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    const written = await write(...args);

    await during();

    return written;
  });
}

/** Runs `before` right before the next address write reaches the store. */
function beforeNextWrite(t: App, before: () => Promise<void>) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    await before();

    return write(...args);
  });
}

/** Runs `before` right before the next address write and `after` right after it commits. */
function aroundNextWrite(t: App, before: () => Promise<void>, after: () => Promise<void>) {
  const users = t.stores.users;
  const write = users.changeEmail.bind(users);

  vi.spyOn(users, 'changeEmail').mockImplementationOnce(async (...args) => {
    await before();

    const written = await write(...args);

    await after();

    return written;
  });
}

/** Removes the password of the account at `email`: an account that signs in only through a provider. */
async function passwordless(t: App, userId: string, email: string) {
  await t.stores.users.changeEmail(userId, {
    from: email as never,
    to: email as never,
    clearPassword: true,
  });
}

/** Redeems the reset link with the intruder's password; resolves to the reset's answer. */
const redeem = (t: App, token: string) =>
  t.auth.resetPassword({ token, password: NEW_PASSWORD, meta: meta() });

const login = (t: App) =>
  t.auth.login({ email: 'ada@example.com', password: NEW_PASSWORD, meta: meta() });

describe('A163: a reset link redeemed inside an email revert', () => {
  it("refuses the intruder's reset link between the revert's address write and its token sweep", async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const reset = await requestReset(t, 'mallory@evil.example');
    let redeemed: unknown;

    expect(reset).not.toBe('');

    afterNextWrite(t, async () => {
      redeemed = await redeem(t, reset);
    });

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses a reset link that outlived a failed run, redeemed inside the retry', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    let reset = '';

    // The first run: the intruder asks for a reset just before the address
    // goes back, then the run's token sweep fails, so the link survives it.
    beforeNextWrite(t, async () => {
      reset = await requestReset(t, 'mallory@evil.example');
      vi.spyOn(t.auth.context.tokens, 'revokeAll').mockRejectedValueOnce(new Error('store down'));
    });

    await expect(t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(reset).not.toBe('');

    expect(
      await t.auth.context.tokens.findKeyed('email-revert-retry', moved.revert),
    ).not.toBeNull();

    // The retry: the intruder redeems that link once the address write is in.
    let redeemed: unknown;

    afterNextWrite(t, async () => {
      redeemed = await redeem(t, reset);
    });

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
    expect(await t.stores.sessions.listByUser(session.userId)).toEqual([]);
  });

  it('refuses a reset link minted after the first sweep and redeemed between the write and the last one', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    let reset = '';
    let redeemed: unknown;

    // A reset job that looked the account up at the intruder's address mints
    // its link after the sweep that runs before the write, and the intruder
    // redeems it once the write is in.
    aroundNextWrite(
      t,
      async () => {
        reset = await requestReset(t, 'mallory@evil.example');
      },
      async () => {
        redeemed = await redeem(t, reset);
      },
    );

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(reset).not.toBe('');
    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses a reset link a job minted for the intruder after the revert finished', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const tokens = t.auth.context.tokens;
    const issue = tokens.issueLink.bind(tokens);
    let reverted: unknown;

    // The job looked the account up at the intruder's address; the whole
    // revert runs before it mints its link, so no sweep ever sees the link.
    vi.spyOn(tokens, 'issueLink').mockImplementationOnce(async (...args) => {
      reverted = await t.auth.revertEmailChange({ token: moved.revert, meta: meta() });

      return issue(...args);
    });

    const reset = await requestReset(t, 'mallory@evil.example');

    expect(reverted).toMatchObject({ ok: true });
    expect(t.mailer.last('password-reset')).toMatchObject({ to: 'mallory@evil.example' });
    expect((await t.stores.users.findById(session.userId))?.email).toBe('ada@example.com');

    expect(await t.auth.inspectPasswordReset({ token: reset, meta: meta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(await redeem(t, reset)).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'password.reset_failed',
      reason: 'address_changed',
    });

    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses a reset that redeemed its link before the revert and writes after it', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const reset = await requestReset(t, 'mallory@evil.example');
    const tokens = t.auth.context.tokens;
    const spend = tokens.redeemLink.bind(tokens);
    let reverted: unknown;

    // The intruder's reset has read the account and redeemed its link; the
    // whole revert runs before the reset writes its hash.
    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      const redeemed = await spend(...args);

      reverted = await t.auth.revertEmailChange({ token: moved.revert, meta: meta() });

      return redeemed;
    });

    expect(await redeem(t, reset)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(reverted).toMatchObject({ ok: true });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses, on an account with no password, a reset checked before the write and redeemed after it', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');
    const tokens = t.auth.context.tokens;
    const spend = tokens.redeemLink.bind(tokens);
    let reached = () => undefined as void;
    let release = () => undefined as void;
    const atRedemption = new Promise<void>((resolve) => (reached = resolve));
    const released = new Promise<void>((resolve) => (release = resolve));
    let resetting: Promise<unknown> = Promise.resolve();
    let redeemed: unknown;

    await passwordless(t, session.userId, 'mallory@evil.example');

    // The reset passes its address check (and reads "no password") before the
    // revert's write, and spends its link and writes right after it: with no
    // password before or after the revert, only the address tells them apart.
    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      reached();
      await released;

      return spend(...args);
    });

    aroundNextWrite(
      t,
      async () => {
        const reset = await requestReset(t, 'mallory@evil.example');

        resetting = redeem(t, reset);
        await atRedemption;
      },
      async () => {
        release();
        redeemed = await resetting;
      },
    );

    expect(await t.auth.revertEmailChange({ token: moved.revert, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(redeemed).toMatchObject({ ok: false, code: 'invalid_token' });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });

  it('refuses, on an account with no password, a reset that redeemed before the revert and writes after it', async () => {
    const t = setup({ logger: quiet });
    const { session } = await t.signedInUser();
    const moved = await changed(t, session, 'mallory@evil.example');

    await passwordless(t, session.userId, 'mallory@evil.example');

    const reset = await requestReset(t, 'mallory@evil.example');
    const tokens = t.auth.context.tokens;
    const spend = tokens.redeemLink.bind(tokens);
    let reverted: unknown;

    vi.spyOn(tokens, 'redeemLink').mockImplementationOnce(async (...args) => {
      const redeemed = await spend(...args);

      reverted = await t.auth.revertEmailChange({ token: moved.revert, meta: meta() });

      return redeemed;
    });

    expect(await redeem(t, reset)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(reverted).toMatchObject({ ok: true });
    expect((await t.stores.users.findCredentialById(session.userId))?.passwordHash).toBeNull();
    expect(await login(t)).toMatchObject({ ok: false });
  });
});
