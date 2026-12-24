// A230: a squatter's session outliving a verification whose answer was lost.
//
// A squatter registers the victim's address first and keeps a session. The
// real owner opens the verification link, the store marks the address
// verified, then the connection drops and `markEmailVerified` throws. A
// verification that stops at the throw leaves the address verified with the
// squatter still signed in (the revocation never runs) and no
// `email.verified` row.
//
// Stopped by: flows/email-verification.ts (`markVerified`: a mark that throws
//   is read back; when the account holds the address verified, the revocation
//   and the event follow as after a mark that answered), flows/read-back.ts
//   (when the mark is not seen, or the read fails too, every session of the
//   account is ended before the store's error is thrown, as a mark still
//   running may commit later).
// Learn: Email verification and account pre-hijacking (/auth/learn/email-verification/)
import { describe, expect, it, vi } from 'vitest';

import { meta, setup } from './support';

const VICTIM = 'victim@example.com';

const linkTo = (app: ReturnType<typeof setup>) => {
  const mail = app.mailer.sent.filter((m) => m.type === 'verify-email' && m.to === VICTIM).at(-1);

  return (mail?.type === 'verify-email' ? (mail.url ?? '') : '').split('#')[1] ?? '';
};

/** The squatter signed in on the victim's address; the next mark commits, then the connection drops. */
async function squatted(after?: (app: ReturnType<typeof setup>) => void) {
  const app = setup({ emailVerification: { kind: 'link', linkWithoutSession: true } });
  const squatter = await app.signedInUser(VICTIM, '198.51.100.66');
  const mark = app.stores.users.markEmailVerified.bind(app.stores.users);

  vi.spyOn(app.stores.users, 'markEmailVerified').mockImplementationOnce(async (...args) => {
    await mark(...args);
    after?.(app);

    throw new Error('connection lost after commit');
  });

  return { app, squatter };
}

describe("A230: a squatter's session outliving a verification whose answer was lost", () => {
  it('signs the squatter out and writes the event when the mark committed', async () => {
    const { app, squatter } = await squatted();

    const result = await app.auth.verifyEmailLink({
      token: linkTo(app),
      session: null,
      meta: meta('203.0.113.9'),
    });

    expect(result).toEqual({ ok: true, value: { session: null } });
    expect(await app.sessionOf(squatter.token)).toBeNull();
    expect(app.audit.types()).toContain('email.verified');
  });

  it('signs the squatter out when the account cannot be read back', async () => {
    const { app, squatter } = await squatted((app) => {
      vi.spyOn(app.stores.users, 'findById').mockRejectedValueOnce(new Error('read failed'));
    });

    await expect(
      app.auth.verifyEmailLink({ token: linkTo(app), session: null, meta: meta('203.0.113.9') }),
    ).rejects.toThrow('connection lost after commit');

    vi.restoreAllMocks();

    expect(await app.sessionOf(squatter.token)).toBeNull();
  });

  it('signs the squatter out when the mark commits only after the read back', async () => {
    const app = setup({ emailVerification: { kind: 'link', linkWithoutSession: true } });
    const squatter = await app.signedInUser(VICTIM, '198.51.100.66');
    const mark = app.stores.users.markEmailVerified.bind(app.stores.users);
    let late: (() => Promise<unknown>) | undefined;

    vi.spyOn(app.stores.users, 'markEmailVerified').mockImplementationOnce((...args) => {
      late = () => mark(...args);

      return Promise.reject(new Error('timed out'));
    });

    await expect(
      app.auth.verifyEmailLink({ token: linkTo(app), session: null, meta: meta('203.0.113.9') }),
    ).rejects.toThrow('timed out');

    await late?.();

    expect(await app.sessionOf(squatter.token)).toBeNull();
  });
});
