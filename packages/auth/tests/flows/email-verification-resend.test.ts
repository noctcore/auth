// Asking for a verification mail with no session (`resendEmailVerification`).
// What an attacker can read from it is in A003 and A004.
import { describe, expect, it } from 'vitest';

import { meta, PASSWORD, settled, setup } from './setup';
import type { StoredSession } from '../../src/ports/stores';

const EMAIL = 'ada@example.com';
const HOUR = 3_600_000;

type App = ReturnType<typeof setup>;
type Session = StoredSession<Record<string, never>>;

/** An app where `EMAIL` registered and has no session, as after a sign-up. */
async function justRegistered(overrides: Parameters<typeof setup>[0] = {}) {
  const app = setup(overrides);

  await app.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
  await settled();
  app.mailer.sent.length = 0;

  return app;
}

async function resend(app: App, email = EMAIL, ip?: string) {
  const answer = await app.auth.resendEmailVerification({ email, meta: meta(ip) });

  await settled();

  return answer;
}

const ignored = (app: App) =>
  app.audit.events
    .filter((e) => e.type === 'email.verification_request_ignored')
    .map((e) => e.reason);

const verifyMails = (app: App) => app.mailer.sent.filter((m) => m.type === 'verify-email');
const tokenOf = (app: App) => app.mailer.last('verify-email')?.url?.split('#')[1] ?? '';

describe('a verification mail asked for without a session', () => {
  it('mails a visitor who just registered a code that verifies once they sign in', async () => {
    const app = await justRegistered();

    expect(await resend(app, ' ADA@example.com ')).toEqual({ ok: true, value: undefined });
    expect(verifyMails(app).map((m) => m.to)).toEqual([EMAIL]);

    const login = await app.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const verified = await app.auth.verifyEmailCode({
      session: login.value.session.session,
      code: app.mailer.last('verify-email')?.code ?? '',
      meta: meta(),
    });

    expect(verified.ok).toBe(true);
  });

  it('replaces an expired link, and a live one, with the new link', async () => {
    const app = setup({ emailVerification: { kind: 'link', linkWithoutSession: true } });

    const open = (token: string) =>
      app.auth.verifyEmailLink({ token, session: null, meta: meta() });

    await app.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();
    app.clock.advance(24 * HOUR);

    const expired = await open(tokenOf(app));

    expect(!expired.ok && expired.reason).toBe('verification_expired');

    await resend(app);

    const older = tokenOf(app);

    await resend(app);

    const replaced = await open(older);

    expect(!replaced.ok && replaced.reason).toBe('verification_unknown');
    expect(await open(tokenOf(app))).toEqual({ ok: true, value: { session: null } });
  });

  it('writes the request and the mail with the meta of the request', async () => {
    const app = await justRegistered();
    const before = app.audit.events.length;

    await resend(app, EMAIL, '198.51.100.4');

    const rows = app.audit.events.slice(before);

    expect(rows.map((e) => e.type).sort()).toEqual([
      'email.verification_requested',
      'email.verification_sent',
    ]);

    expect(rows.find((e) => e.type === 'email.verification_requested')).not.toHaveProperty(
      'userId',
    );

    expect(rows.map((e) => e.meta?.ip)).toEqual(['198.51.100.4', '198.51.100.4']);
  });

  it('mails nothing to an unknown, a verified or a disabled account, and records why', async () => {
    const app = await justRegistered();
    const user = await app.stores.users.findCredentialByEmail(EMAIL as never);

    if (!user) throw new Error('no user');

    await resend(app, 'ghost@example.com');
    await app.stores.users.markEmailVerified(user.id, EMAIL as never);
    await resend(app);
    await app.auth.accounts.disable({ userId: user.id, actor: 'support-1', reason: 'closed' });
    await resend(app);

    expect(verifyMails(app)).toEqual([]);
    expect(ignored(app)).toEqual(['unknown_user', 'already_verified', 'disabled_account']);
  });

  it('mails nothing for a user the store answers unreadable', async () => {
    const app = await justRegistered();
    const find = app.stores.users.findCredentialByEmail.bind(app.stores.users);

    app.stores.users.findCredentialByEmail = async (email) => {
      const found = await find(email);

      return Object.defineProperty({ ...found }, 'name', {
        enumerable: true,
        get() {
          throw new Error('unreadable');
        },
      }) as typeof found;
    };

    await resend(app);

    expect(verifyMails(app)).toEqual([]);
    expect(ignored(app)).toEqual(['user_not_readable']);
  });

  it('refuses a malformed address and a captcha that did not pass', async () => {
    const app = setup({
      captcha: { verify: async (token) => (token === 'good' ? 'pass' : 'reject') },
    });

    const ask = (email: string, captchaToken: string) =>
      app.auth.resendEmailVerification({ email, captchaToken, meta: meta() });

    expect(await ask(EMAIL, 'bad')).toMatchObject({ ok: false, code: 'captcha_failed' });
    expect(await ask('not-an-email', 'good')).toMatchObject({ ok: false, code: 'invalid_email' });
    expect(app.audit.types()).not.toContain('email.verification_requested');
  });
});

describe('limits on verification mails asked for without a session', () => {
  it('mails one address three times an hour from any number of IPs, and answers the same after', async () => {
    const app = await justRegistered();
    const answers = [];

    for (let i = 0; i < 5; i++) answers.push(await resend(app, EMAIL, `198.51.100.${i}`));

    expect(answers).toEqual(Array.from({ length: 5 }, () => ({ ok: true, value: undefined })));
    expect(verifyMails(app)).toHaveLength(3);
    expect(ignored(app)).toEqual(['mail_limit', 'mail_limit']);

    app.clock.advance(HOUR);
    await resend(app);
    expect(verifyMails(app)).toHaveLength(4);
  });

  it('spends the limit of an address before it looks the address up', async () => {
    const app = await justRegistered();
    let lookups = 0;
    const find = app.stores.users.findCredentialByEmail.bind(app.stores.users);

    app.stores.users.findCredentialByEmail = (email) => (lookups++, find(email));

    for (let i = 0; i < 5; i++) await resend(app, 'ghost@example.com');

    expect(lookups).toBe(3);
  });

  it('keeps the audit row when `maxPending` drops new tasks', async () => {
    const app = setup({ background: { maxPending: 1 } });

    // The sign-up's mail never settles, so it holds the only slot.
    app.mailer.send = () => new Promise<void>(() => undefined);
    await app.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });
    await settled();
    await resend(app, 'ghost@example.com');

    expect(ignored(app)).toEqual(['unknown_user']);
  });

  it('refuses one client after ten requests a minute, whatever addresses it names', async () => {
    const app = await justRegistered();

    for (let i = 0; i < 10; i++)
      expect((await resend(app, `someone${i}@example.com`)).ok).toBe(true);

    expect(await resend(app)).toMatchObject({ ok: false, code: 'rate_limited' });
    expect(verifyMails(app)).toEqual([]);
    expect((await resend(app, EMAIL, '198.51.100.9')).ok).toBe(true);
    expect(verifyMails(app)).toHaveLength(1);
  });

  it("leaves the signed-in user's own budget alone", async () => {
    const app = setup();
    const { session } = await app.signedInUser(EMAIL);

    for (let i = 0; i < 4; i++) await resend(app, EMAIL, `198.51.100.${i}`);

    expect(await app.auth.requestEmailVerification({ session, meta: meta() })).toEqual({
      ok: true,
      value: { sent: true },
    });
  });
});

describe('a verification mail that cannot be sent', () => {
  const link = { kind: 'link', linkWithoutSession: true } as const;

  const fromSession = async (app: App, session: Session) =>
    app.auth.requestEmailVerification({ session, meta: meta() });

  it.each([
    ['without a session', (app: App) => resend(app), undefined],
    ['from a session', fromSession, { sent: true }],
  ])('leaves the old link working when `maxPending` drops it, asked %s', async (_, ask, value) => {
    const app = setup({ emailVerification: link, background: { maxPending: 1 } });
    const { session } = await app.signedInUser(EMAIL);

    await settled();

    const older = tokenOf(app);

    const sentRows = () =>
      app.audit.types().filter((type) => type === 'email.verification_sent').length;

    const before = sentRows();

    // Someone else's mail never settles and holds the only slot.
    app.mailer.send = () => new Promise<void>(() => undefined);
    await app.auth.register({ email: 'grace@example.com', password: PASSWORD, meta: meta() });
    await settled();

    const afterOther = sentRows();

    expect(await ask(app, session)).toEqual({ ok: true, value });
    await settled();

    expect(
      await app.auth.verifyEmailLink({ token: older, session: null, meta: meta() }),
    ).toMatchObject({ ok: true });

    // And no row says a mail was sent.
    expect(sentRows()).toBe(afterOther);
    expect(afterOther).toBe(before + 1);
  });

  it.each(['link', 'both'] as const)(
    'keeps the token out of the log when `urls.verifyEmail` throws (%s)',
    async (kind) => {
      const tokens: string[] = [];
      const lines: string[] = [];

      const write = (message: string, context?: unknown) =>
        void lines.push(`${message} ${JSON.stringify(context)}`);

      const app = setup({
        emailVerification: { kind },
        logger: { warn: write, error: write },
        urls: {
          resetPassword: (token) => `https://app.example/reset#${token}`,
          verifyEmail: (token) => {
            tokens.push(token);

            throw new Error(`no link for ${token}`, { cause: token });
          },
        },
      });

      // Sign-up, the resend, and the request from a session: one shared function.
      const { session } = await app.signedInUser(EMAIL);

      await resend(app);

      // The same answer as for a mail that fails: the log says it, as at sign-up.
      expect(await fromSession(app, session)).toEqual({ ok: true, value: { sent: true } });
      await settled();
      expect(tokens).toHaveLength(3);

      for (const token of tokens) expect(lines.join('\n')).not.toContain(token);

      expect(
        lines.filter((line) =>
          line.startsWith('urls.verifyEmail threw; no verification mail was sent'),
        ),
      ).toHaveLength(3);

      const failed = lines.filter((line) =>
        line.startsWith('Background task failed: verification mail'),
      );

      expect(failed).toHaveLength(3);

      for (const line of failed)
        expect(line).toContain('urls.verifyEmail threw; no verification mail was sent');
    },
  );
});
