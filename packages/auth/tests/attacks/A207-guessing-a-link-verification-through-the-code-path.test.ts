// A207: burning a mailed verification link through the code path
// (`emailVerification.kind: 'link'`).
//
// In `link` mode the token row holds a SHA-256 of the link token, so no code
// can ever match it. But a client with a session for the account could still
// call `verifyEmailCode`: every wrong code counted an attempt against the
// link's row, and at `maxAttempts` the row was removed and the user's mailed
// link stopped working.
//
// Stopped by: flows/email-verification.ts (`verifyEmailCode` in `link` mode
//   checks the code as for a user without a code row: the same HMAC and the
//   same store lookup, under an id no user can have, then the same refusal as
//   an unknown code; the link row is never read, counted or removed).
// Learn: Email verification and account pre-hijacking (/auth/learn/email-verification/)
import { describe, expect, it } from 'vitest';

import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { meta, recordStoreCalls, setup, tokenOf } from './support';

const linkApp = (extra: Record<string, unknown> = {}) =>
  setup({ emailVerification: { kind: 'link', ...extra } as never });

function linkToken(app: ReturnType<typeof setup>) {
  const mail = app.mailer.sent.filter((m) => m.type === 'verify-email').at(-1);

  if (mail?.type !== 'verify-email') throw new Error('no verification mail');

  return tokenOf(mail.url);
}

describe('A207: guessing a link verification through the code path', () => {
  it('leaves the link usable after more wrong codes than the attempt cap allows', async () => {
    const app = linkApp({ maxAttempts: 3 });
    const { session } = await app.signedInUser();
    const token = linkToken(app);

    for (let i = 0; i < 5; i += 1) {
      const result = await app.auth.verifyEmailCode({
        session,
        code: String(i).repeat(8),
        meta: meta(),
      });

      expect(result).toMatchObject({ ok: false, code: 'invalid_token' });
    }

    const row = await app.stores.tokens.findByUser(TOKEN_PURPOSE.emailVerification, session.userId);

    expect(row).not.toBeNull();
    expect(row?.attempts).toBe(0);

    const link = await app.auth.verifyEmailLink({ token, session, meta: meta() });

    expect(link.ok).toBe(true);
  });

  it('refuses the code path with the result of an unknown code', async () => {
    const app = linkApp();
    const { session } = await app.signedInUser();
    const reference = setup({ emailVerification: { kind: 'code' } as never });
    const { session: other } = await reference.signedInUser();

    await reference.stores.tokens.consume(
      TOKEN_PURPOSE.emailVerification,
      (await reference.stores.tokens.findByUser(TOKEN_PURPOSE.emailVerification, other.userId))
        ?.hash ?? '',
    );

    const refused = await app.auth.verifyEmailCode({ session, code: '12345678', meta: meta() });

    const unknown = await reference.auth.verifyEmailCode({
      session: other,
      code: '12345678',
      meta: meta(),
    });

    expect(refused).toEqual(unknown);
    expect(refused).toMatchObject({ ok: false, code: 'invalid_token' });
  });

  it('makes the same token store round trips as an unknown code in code mode', async () => {
    const traces = [];

    for (const kind of ['code', 'link'] as const) {
      const app = setup({ emailVerification: { kind } as never });
      const { session } = await app.signedInUser();

      const row = await app.stores.tokens.findByUser(
        TOKEN_PURPOSE.emailVerification,
        session.userId,
      );

      // code mode: remove the row so the code is unknown; link mode keeps its link row.
      if (kind === 'code' && row)
        await app.stores.tokens.consume(TOKEN_PURPOSE.emailVerification, row.hash);

      const { calls } = recordStoreCalls(app.stores);

      await app.auth.verifyEmailCode({ session, code: '12345678', meta: meta() });

      traces.push(calls.filter((c) => c.startsWith('tokens.')));
    }

    expect(traces[1]).toEqual(traces[0]);
  });
});
