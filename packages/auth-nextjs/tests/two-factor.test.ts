// The full two-factor sign-in through Server Actions: the password answers a
// challenge and writes nothing, the code answers a session that setSession
// writes (with the remembered device's cookie), and the remembered device
// skips the code on the next sign-in.
import { AuthConfigError, createAuth } from '@noctcore/auth';
import { headers } from 'next/headers';
import {
  manualClock,
  memoryStores,
  MemoryTwoFactorStore,
  plainHasher,
  recordingMailer,
} from '@noctcore/auth/testing';
import {
  totpCode,
  twoFactor,
  TOTP_PERIOD_SECONDS,
  type SecretCipher,
} from '@noctcore/auth/two-factor';
import { describe, expect, it } from 'vitest';
import { createNextAuth } from '../src';
import { written, writtenByNext } from './next-request';
import { AUTH_SECRET, Browser, CSRF_SECRET, EMAIL, META, ORIGIN, PASSWORD } from './support';

const STEP = TOTP_PERIOD_SECONDS * 1000;

/** Not encryption: the secret as hex, enough for the plugin to store and read it back. */
const cipher: SecretCipher = {
  encrypt: async (secret) => Buffer.from(secret).toString('hex'),
  decrypt: async (ciphertext) => new Uint8Array(Buffer.from(ciphertext, 'hex')),
};

/** RFC 4648 base32, as the enrollment shows the secret to type. */
function base32(text: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of text.replace(/=+$/u, '')) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;

    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }

  return new Uint8Array(bytes);
}

function twoFactorSetup(secure: boolean) {
  const clock = manualClock();

  const auth = createAuth({
    allowTestHelpers: true,
    stores: memoryStores(clock),
    clock,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie: { secure } },
    secret: AUTH_SECRET,
    urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
    mailer: recordingMailer(),
    plugins: [twoFactor({ store: new MemoryTwoFactorStore(), cipher, issuer: 'Acme' })],
  });

  const next = createNextAuth({
    auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
  });

  const codeFor = (secret: string) => totpCode(base32(secret), Math.floor(clock.now() / STEP));

  /** A user with a confirmed factor, signed in once through the core to enroll. */
  async function enrolled(): Promise<string> {
    await auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const { session } = login.value.session;
    const started = await auth.twoFactor.enroll({ session, meta: META });

    if (!started.ok) throw new Error(started.reason);

    const confirmed = await auth.twoFactor.confirmEnrollment({
      session,
      code: codeFor(started.value.secret),
      meta: META,
    });

    if (!confirmed.ok) throw new Error(confirmed.reason);

    // The code enrollment spent is not accepted again: move to the next step.
    clock.advance(STEP);

    return started.value.secret;
  }

  // The login page's action: a session, or a challenge for the next screen.
  const signIn = next.action(
    async (ctx, form: FormData) => {
      const result = await auth.login({
        email: form.get('email') as string,
        password: form.get('password') as string,
        deviceToken: ctx.readDeviceToken(),
        meta: ctx.meta,
      });

      if (!result.ok) return { kind: 'refused' as const };

      if (result.value.kind === 'challenge')
        return { kind: 'challenge' as const, challenge: result.value.challenge };

      ctx.setSession(result.value.session);

      return { kind: 'session' as const };
    },
    { session: 'optional' },
  );

  // The second screen's action, as the guide's snippet: a code from the form,
  // or else the remembered device, read from its cookie on the server.
  const secondFactor = next.action(
    async (ctx, form: FormData) => {
      const code = form.get('code');
      const cookieHeader = (await headers()).get('cookie');

      const proof =
        typeof code === 'string' && code !== ''
          ? ({ kind: 'totp', code } as const)
          : ({
              kind: 'trusted-device',
              token: auth.twoFactor.readTrustedDeviceToken(cookieHeader),
            } as const);

      const result = await auth.twoFactor.verifyChallenge({
        challenge: form.get('challenge') as string,
        proof,
        rememberDevice: form.get('remember') === 'on',
        meta: ctx.meta,
      });

      if (!result.ok) return { ok: false as const };

      return {
        ok: true as const,
        ...ctx.setSession(result.value.session, { trustedDevice: result.value.trustedDevice }),
      };
    },
    { session: 'optional' },
  );

  const whoami = next.action(async (ctx, _form: FormData) => ctx.signedIn.user.email);

  return { auth, next, clock, codeFor, enrolled, signIn, secondFactor, whoami };
}

async function visited(next: ReturnType<typeof twoFactorSetup>['next']): Promise<Browser> {
  const browser = new Browser();

  await browser.fetch(next.route(() => new Response('page'), { session: 'optional' }));

  return browser;
}

/** Signs in with the password from `browser`, expecting a challenge; returns it. */
async function challengeFor(
  t: ReturnType<typeof twoFactorSetup>,
  browser: Browser,
): Promise<string> {
  const result = await browser.act(t.signIn, [
    browser.form({ email: EMAIL, password: PASSWORD }),
  ] as const);

  if (!('kind' in result) || result.kind !== 'challenge')
    throw new Error(`expected a challenge: ${JSON.stringify(result)}`);

  return result.challenge;
}

describe('the two-factor sign-in through actions', () => {
  it('answers a challenge and writes nothing, then signs in with the code', async () => {
    const t = twoFactorSetup(false);
    const secret = await t.enrolled();
    const browser = await visited(t.next);
    const preSessionToken = browser.cookie('csrf');

    const challenged = await challengeFor(t, browser);

    // Nothing is written yet: no session, and the pre-session's token stands.
    expect(written()).toEqual([]);
    expect(browser.cookie('session')).toBeUndefined();
    expect(browser.cookie('csrf')).toBe(preSessionToken);

    const done = await browser.act(t.secondFactor, [
      browser.form({ challenge: challenged, code: t.codeFor(secret) }),
    ] as const);

    expect(done).toMatchObject({ ok: true });
    expect(browser.cookie('session')).toBeDefined();
    expect(browser.cookie('csrf')).not.toBe(preSessionToken);
    expect((done as { csrfToken: string }).csrfToken).toBe(browser.cookie('csrf'));
    expect(await browser.act(t.whoami, [browser.form()] as const)).toBe(EMAIL);
  });

  it('refuses a wrong code and a spent challenge, writing no session', async () => {
    const t = twoFactorSetup(false);
    const secret = await t.enrolled();
    const browser = await visited(t.next);

    const challenged = await challengeFor(t, browser);

    const code = t.codeFor(secret);
    const wrong = code === '000000' ? '111111' : '000000';

    expect(
      await browser.act(t.secondFactor, [
        browser.form({ challenge: challenged, code: wrong }),
      ] as const),
    ).toEqual({ ok: false });

    expect(browser.cookie('session')).toBeUndefined();

    await browser.act(t.secondFactor, [browser.form({ challenge: challenged, code })] as const);

    const replayed = await visited(t.next);

    expect(
      await replayed.act(t.secondFactor, [replayed.form({ challenge: challenged, code })] as const),
    ).toEqual({ ok: false });

    expect(replayed.cookie('session')).toBeUndefined();
  });

  it('writes the remembered device cookie with the core attributes, and it skips the code next time', async () => {
    const t = twoFactorSetup(true);
    const secret = await t.enrolled();
    const browser = await visited(t.next);

    const challenged = await challengeFor(t, browser);

    await browser.act(t.secondFactor, [
      browser.form({ challenge: challenged, code: t.codeFor(secret), remember: 'on' }),
    ] as const);

    const remembered = written().find((line) => line.startsWith('__Host-two-factor-device='));

    expect(remembered).toMatch(/; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/u);

    // And as Next.js serializes it: still a valid __Host- cookie.
    expect(writtenByNext().find((line) => line.startsWith('__Host-two-factor-device='))).toMatch(
      /; Path=\/; Expires=[^;]+; Max-Age=\d+; Secure; HttpOnly; SameSite=lax$/iu,
    );

    expect(browser.cookie('two-factor-device')).toBeDefined();

    // A new sign-in from the same browser: the remembered device answers the
    // challenge, its cookie read on the server, never sent as an argument.
    await browser.act(
      t.next.action(async (ctx, _form: FormData) => ctx.signOut()),
      [browser.form()] as const,
    );

    const again = await challengeFor(t, browser);

    const passed = await browser.act(t.secondFactor, [browser.form({ challenge: again })] as const);

    expect(passed).toMatchObject({ ok: true });
    expect(await browser.act(t.whoami, [browser.form()] as const)).toBe(EMAIL);
  });

  it('refuses a remembered device cookie named like the session, CSRF or device cookie', async () => {
    const t = twoFactorSetup(true);

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: META });

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const issued = login.value.session;

    for (const name of ['__Host-session', '__Host-csrf', '__Host-device', '__Host-presession']) {
      const browser = await visited(t.next);

      const trustedDevice = {
        token: 'device-token',
        expiresAt: 0,
        cookie: { ...issued.cookie, name },
      };

      const write = t.next.action(
        async (ctx, _form: FormData) => ctx.setSession(issued, { trustedDevice }),
        { session: 'optional' },
      );

      await expect(browser.act(write, [browser.form()] as const)).rejects.toThrow(
        new AuthConfigError(
          `The remembered device cookie cannot be named ${name}: it would overwrite another auth cookie`,
        ),
      );

      expect(written()).toEqual([]);
    }
  });
});
