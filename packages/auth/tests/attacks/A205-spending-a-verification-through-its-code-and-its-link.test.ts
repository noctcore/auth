// A205: spending one verification twice through its code and its link, or
// using one to widen the other (`emailVerification.kind: 'both'`).
//
// With `kind: 'both'` one verification mail carries a code and a link. An
// attacker who holds one of them (a forwarded mail, a shared screen, a squatter
// with a session) tries to spend the verification twice, in either order or at
// once; to get a fresh guess budget for the code through the link; to learn
// the link from the code's answers; to keep an old code or link alive past a
// resend or past the shared expiry; to read the link where only a code was
// mailed; to read either secret out of a leaked token store; or to tell the
// mode apart by the store round trips of a code check.
//
// Stopped by: tokens/one-time-tokens.ts (`issueCodeAndLink` stores ONE row:
//   filed under the SHA-256 of the link token, with the code's HMAC in its
//   data, so the atomic consume of that row spends both, the code's attempts
//   count on that row, and a resend replaces it; `redeemCode` checks the code
//   against the stored HMAC with the same work as a plain code row, and no
//   redemption hands the HMAC back), flows/email-verification.ts (one mail
//   with both, the link checked as in link mode, the code as in code mode),
//   flows/resolve-settings.ts (`both` needs `urls.verifyEmail`; its default
//   lifetime is the code's 15 minutes).
// Learn: Email verification and account pre-hijacking (/auth/learn/email-verification/)
import { describe, expect, it } from 'vitest';

import type { AuthMailEvent } from '../../src';
import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { EMAIL, meta, recordStoreCalls, settled, setup, tokenOf } from './support';

const both = (extra: Record<string, unknown> = {}) =>
  setup({ emailVerification: { kind: 'both', ...extra } as never });

type App = ReturnType<typeof setup>;

function verificationMail(app: App, email = EMAIL) {
  const mail = app.mailer.sent.filter((m) => m.type === 'verify-email' && m.to === email).at(-1);

  if (mail?.type !== 'verify-email') throw new Error(`no verification mail to ${email}`);

  return mail;
}

function secrets(app: App, email = EMAIL) {
  const mail = verificationMail(app, email);

  return { code: mail.code ?? '', token: tokenOf(mail.url) };
}

const isVerified = async (app: App, userId: string) =>
  (await app.stores.users.findById(userId))?.emailVerified ?? false;

const verifiedEvents = (app: App) => app.audit.types().filter((t) => t === 'email.verified');

describe('A205: spending a verification through its code and its link', () => {
  it('mails one code and one link, each a working secret', async () => {
    const app = both();
    const { session } = await app.signedInUser();
    const mail = verificationMail(app);

    expect(mail.code).toMatch(/^\d{8}$/u);
    expect(tokenOf(mail.url)).toMatch(/^[0-9a-f]{64}$/u);
    expect(app.mailer.sent.filter((m) => m.type === 'verify-email')).toHaveLength(1);

    const result = await app.auth.verifyEmailCode({ session, code: mail.code ?? '', meta: meta() });

    expect(result.ok).toBe(true);
  });

  it('refuses the link once the code has spent the verification', async () => {
    const app = both();
    const { session } = await app.signedInUser();
    const { code, token } = secrets(app);

    const first = await app.auth.verifyEmailCode({ session, code, meta: meta() });

    if (!first.ok || !first.value.session) throw new Error('code refused');

    const second = await app.auth.verifyEmailLink({
      token,
      session: first.value.session.session,
      meta: meta(),
    });

    expect(second).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(verifiedEvents(app)).toHaveLength(1);
  });

  it('refuses the code once the link has spent the verification', async () => {
    const app = both();
    const { session } = await app.signedInUser();
    const { code, token } = secrets(app);

    const first = await app.auth.verifyEmailLink({ token, session, meta: meta() });

    if (!first.ok || !first.value.session) throw new Error('link refused');

    const second = await app.auth.verifyEmailCode({
      session: first.value.session.session,
      code,
      meta: meta(),
    });

    expect(second).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(verifiedEvents(app)).toHaveLength(1);
  });

  it('verifies exactly once when the code and the link race', async () => {
    for (let round = 0; round < 10; round++) {
      const app = both();
      const { session } = await app.signedInUser();
      const { code, token } = secrets(app);

      const results = await Promise.all(
        round % 2 === 0
          ? [
              app.auth.verifyEmailCode({ session, code, meta: meta() }),
              app.auth.verifyEmailLink({ token, session, meta: meta() }),
            ]
          : [
              app.auth.verifyEmailLink({ token, session, meta: meta() }),
              app.auth.verifyEmailCode({ session, code, meta: meta() }),
            ],
      );

      expect(results.filter((r) => r.ok)).toHaveLength(1);
      expect(results.find((r) => !r.ok)).toMatchObject({ ok: false, code: 'invalid_token' });
      expect(verifiedEvents(app)).toHaveLength(1);
    }
  });

  it('keeps the code to its attempt budget while the link exists, and a refused link adds none', async () => {
    const app = both({ maxAttempts: 3 });
    const { session } = await app.signedInUser();
    const { code, token } = secrets(app);
    const wrong = code === '00000000' ? '11111111' : '00000000';
    const eve = await app.signedInUser('eve@example.com', '198.51.100.9');

    expect((await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() })).ok).toBe(false);
    expect((await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() })).ok).toBe(false);

    // The link opened in another account's session is refused and left unspent:
    // that must not hand the code a fresh budget.
    const stolen = await app.auth.verifyEmailLink({ token, session: eve.session, meta: meta() });

    expect(!stolen.ok && stolen.reason).toBe('verification_session_required');

    expect((await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() })).ok).toBe(false);

    const right = await app.auth.verifyEmailCode({ session, code, meta: meta() });

    expect(!right.ok && right.reason).toBe('verification_unknown');
    expect(await isVerified(app, session.userId)).toBe(false);
  });

  it('ends the link too when the code runs out of attempts', async () => {
    const app = both({ maxAttempts: 2 });
    const { session } = await app.signedInUser();
    const { code, token } = secrets(app);
    const wrong = code === '00000000' ? '11111111' : '00000000';

    await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() });
    await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() });

    const link = await app.auth.verifyEmailLink({ token, session, meta: meta() });

    expect(link).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(await isVerified(app, session.userId)).toBe(false);
  });

  it('answers a wrong code the same whether or not a link exists, and never with the link', async () => {
    const answers = [];
    let seen = '';
    let token = '';

    for (const kind of ['code', 'both'] as const) {
      const app = setup({ emailVerification: { kind } as never });
      const { session } = await app.signedInUser();
      const { code } = secrets(app);
      const wrong = code === '00000000' ? '11111111' : '00000000';
      const result = await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() });

      answers.push(result);
      // The last round is `both`: its link, and everything it answered and audited.
      token = secrets(app).token;
      seen = JSON.stringify([result, app.audit.events]);
    }

    expect(answers[1]).toEqual(answers[0]);
    expect(token).toMatch(/^[0-9a-f]{64}$/u);
    expect(seen).not.toContain(token);
  });

  it('refuses the old code and the old link after a resend, and honours the new pair', async () => {
    const app = both();
    const { session } = await app.signedInUser();
    const old = secrets(app);

    app.clock.advance(60_000);

    const resent = await app.auth.requestEmailVerification({ session, meta: meta() });

    expect(resent).toEqual({ ok: true, value: { sent: true } });
    await settled();

    const fresh = secrets(app);

    expect(fresh.token).not.toBe(old.token);

    const oldLink = await app.auth.verifyEmailLink({ token: old.token, session, meta: meta() });

    expect(oldLink).toMatchObject({ ok: false, code: 'invalid_token' });

    // Two random 8-digit codes match once in a hundred million draws.
    const oldCode = await app.auth.verifyEmailCode({ session, code: old.code, meta: meta() });

    expect(oldCode).toMatchObject({ ok: false, code: 'invalid_token' });

    expect(await isVerified(app, session.userId)).toBe(false);

    expect((await app.auth.verifyEmailLink({ token: fresh.token, session, meta: meta() })).ok).toBe(
      true,
    );
  });

  it('expires the code and the link together, after the code lifetime of 15 minutes', async () => {
    for (const spend of ['code', 'link'] as const) {
      const app = both();
      const { session } = await app.signedInUser();
      const { code, token } = secrets(app);

      app.clock.advance(15 * 60_000);

      const result =
        spend === 'code'
          ? await app.auth.verifyEmailCode({ session, code, meta: meta() })
          : await app.auth.verifyEmailLink({ token, session, meta: meta() });

      expect(!result.ok && result.reason).toBe('verification_expired');
    }

    const app = both();

    await app.signedInUser();

    const mail = verificationMail(app);

    expect(mail.expiresAt.getTime() - app.clock.now()).toBe(15 * 60_000);
  });

  it('mails no link where only a code is expected, and no code where only a link is', async () => {
    const hex64 = /[0-9a-f]{64}/u;

    const codeApp = setup();

    await codeApp.signedInUser();

    const codeMail: AuthMailEvent = verificationMail(codeApp);

    expect(Object.keys(codeMail).sort()).toEqual(
      ['code', 'dedupeKey', 'expiresAt', 'to', 'type', 'userId'].sort(),
    );

    expect(JSON.stringify({ ...codeMail, dedupeKey: '' })).not.toMatch(hex64);

    const linkApp = setup({ emailVerification: { kind: 'link' } });

    await linkApp.signedInUser();

    expect(Object.keys(verificationMail(linkApp)).sort()).toEqual(
      ['dedupeKey', 'expiresAt', 'to', 'type', 'url', 'userId'].sort(),
    );
  });

  it('keeps neither secret readable in a leaked token store', async () => {
    const app = both();
    const { session } = await app.signedInUser();
    const { code, token } = secrets(app);
    const row = await app.stores.tokens.findByUser(TOKEN_PURPOSE.emailVerification, session.userId);
    const dump = JSON.stringify(row);

    expect(row).not.toBeNull();
    expect(dump).not.toContain(token);
    expect(dump).not.toContain(code);
  });

  it('makes the same token store round trips for a code check as code verification does', async () => {
    const traces = [];

    for (const kind of ['code', 'both'] as const) {
      const app = setup({ emailVerification: { kind } as never });
      const { session } = await app.signedInUser();
      const { code } = secrets(app);
      const wrong = code === '00000000' ? '11111111' : '00000000';
      const { calls } = recordStoreCalls(app.stores);

      await app.auth.verifyEmailCode({ session, code: wrong, meta: meta() });
      await app.auth.verifyEmailCode({ session, code, meta: meta() });

      traces.push(calls.filter((c) => c.startsWith('tokens.')));
    }

    expect(traces[1]).toEqual(traces[0]);
  });
});
