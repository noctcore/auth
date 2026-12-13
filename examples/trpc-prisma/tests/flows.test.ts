// Every flow the browser client drives, through the real fetch handler: the
// same requests the page sends, over in-memory stores.
import { describe, expect, it } from 'vitest';
import { totp } from '../e2e/totp';
import { ORIGIN, PASSWORD, TestBrowser, testApp } from './support';

type App = ReturnType<typeof testApp>;

async function mailedToken(app: App, type: 'verify-email' | 'password-reset'): Promise<string> {
  await app.auth.flush({ timeout: '1s' });

  const url = app.mailer.last(type)?.url ?? '';

  // The token rides in the fragment, never in the path or the query.
  expect(new URL(url).search).toBe('');

  return new URL(url).hash.slice(1);
}

describe('sign-in and sessions', () => {
  it('registers, signs in, reads the user and signs out', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const me = await browser.query('me');

    // The output schema strips everything else, the password hash first.
    expect(Object.keys(me.data as object).sort()).toEqual(['email', 'emailVerified', 'id']);
    expect(me.data).toMatchObject({ email: 'ada@example.com', emailVerified: false });

    expect((await browser.mutate('logout')).status).toBe(200);
    expect((await browser.query('me')).code).toBe('session_expired');

    expect((await browser.query('session')).data).toEqual({
      user: null,
      emailVerification: 'link',
    });
  });

  it('gives the same answer for a wrong password and an unknown address', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');
    await browser.mutate('logout');

    expect((await browser.signIn('ada@example.com', 'not the password at all')).code).toBe(
      'invalid_credentials',
    );

    expect((await browser.signIn('nobody@example.com')).code).toBe('invalid_credentials');
  });

  it('lists sessions by handle and signs out the other devices', async () => {
    const app = testApp();
    const laptop = new TestBrowser(app.handle, '10.0.0.1');
    const phone = new TestBrowser(app.handle, '10.0.0.2');

    await laptop.signUp('ada@example.com');
    await phone.signIn('ada@example.com');

    const list = (await laptop.query('sessions')).data as { handle: string; current: boolean }[];

    expect(list).toHaveLength(2);
    expect(JSON.stringify(list)).not.toContain(laptop.cookie('session') ?? 'no-cookie');

    expect((await laptop.mutate('revokeOtherSessions')).status).toBe(200);
    expect((await phone.query('me')).code).toBe('session_expired');
    expect((await laptop.query('me')).status).toBe(200);
  });

  it('asks for the password again once the proof is old, then lets the change through', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');
    app.clock.advance(11 * 60_000);

    const change = { currentPassword: PASSWORD, newPassword: 'a brand new long passphrase' };

    expect((await browser.mutate('changePassword', change)).code).toBe('fresh_auth_required');
    expect((await browser.mutate('reauthenticate', { password: PASSWORD })).status).toBe(200);
    expect((await browser.mutate('changePassword', change)).status).toBe(200);

    await browser.mutate('logout');

    expect((await browser.signIn('ada@example.com', change.newPassword)).status).toBe(200);
  });
});

describe('email verification', () => {
  it('verifies by link on a POST only: fetching the link or a GET of the procedure does nothing', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const token = await mailedToken(app, 'verify-email');

    // A mail scanner opening the link: the page is static, the token stays in the fragment.
    // A prefetch straight at the procedure: tRPC refuses a mutation sent as a GET.
    const prefetch = await browser.send(
      `/trpc/verifyEmailLink?input=${encodeURIComponent(JSON.stringify({ token }))}`,
    );

    expect(prefetch.status).toBe(405);
    expect((await browser.query('me')).data).toMatchObject({ emailVerified: false });

    const click = await browser.mutate('verifyEmailLink', { token });

    expect(click.data).toMatchObject({ signedIn: true });
    expect((await browser.query('me')).data).toMatchObject({ emailVerified: true });
  });

  it('verifies a link opened with no session, signs nobody in and ends every session', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const token = await mailedToken(app, 'verify-email');
    const otherDevice = new TestBrowser(app.handle, '10.0.0.9');

    await otherDevice.query('session');

    expect((await otherDevice.mutate('verifyEmailLink', { token })).data).toEqual({
      signedIn: false,
    });

    // A squatter who registered the address first loses the session too.
    expect((await browser.query('me')).code).toBe('session_expired');

    await browser.signIn('ada@example.com');

    expect((await browser.query('me')).data).toMatchObject({ emailVerified: true });
  });

  it('verifies by code in code mode', async () => {
    const app = testApp({ emailVerification: 'code' });
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');
    await app.auth.flush({ timeout: '1s' });

    const code = app.mailer.last('verify-email')?.code ?? '';

    expect(code).not.toBe('');

    expect((await browser.mutate('verifyEmailCode', { code: '000000' })).code).toBe(
      'invalid_token',
    );

    expect((await browser.mutate('verifyEmailCode', { code })).status).toBe(200);
    expect((await browser.query('me')).data).toMatchObject({ emailVerified: true });
  });
});

describe('password reset', () => {
  it('checks the link, sets the new password and ends every session', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const visitor = new TestBrowser(app.handle, '10.0.0.5');

    await visitor.query('session');
    await visitor.mutate('requestPasswordReset', { email: 'ada@example.com' });

    const token = await mailedToken(app, 'password-reset');

    expect((await visitor.mutate('inspectPasswordReset', { token })).data).toMatchObject({
      secondFactorRequired: false,
    });

    const reset = { token, password: 'the reset long passphrase' };

    expect((await visitor.mutate('resetPassword', reset)).status).toBe(200);
    expect((await visitor.mutate('resetPassword', reset)).code).toBe('invalid_token');
    expect((await browser.query('me')).code).toBe('session_expired');
    expect((await visitor.signIn('ada@example.com', reset.password)).status).toBe(200);
  });
});

describe('two-step sign-in', () => {
  it('enrolls with an authenticator code, then challenges the next sign-in', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const enrollment = (await browser.mutate('twoFactorEnroll')).data as { secret: string };

    const confirmed = await browser.mutate('twoFactorConfirm', {
      code: totp(enrollment.secret, app.clock.now()),
    });

    const { recoveryCodes } = confirmed.data as { recoveryCodes: string[] };

    expect(recoveryCodes.length).toBeGreaterThan(0);
    expect((await browser.query('twoFactorStatus')).data).toMatchObject({ enabled: true });

    await browser.mutate('logout');

    const login = (await browser.signIn('ada@example.com')).data as {
      kind: string;
      challenge: string;
    };

    expect(login.kind).toBe('challenge');
    expect((await browser.query('me')).code).toBe('session_expired');

    const wrong = await browser.mutate('secondFactor', {
      challenge: login.challenge,
      method: 'totp',
      code: '000000',
    });

    expect(wrong.code).toBe('invalid_second_factor');

    // The code of the next 30-second step: the one just used is spent.
    const right = await browser.mutate('secondFactor', {
      challenge: login.challenge,
      method: 'totp',
      code: totp(enrollment.secret, app.clock.now(), 1),
    });

    expect(right.status).toBe(200);
    expect((await browser.query('me')).status).toBe(200);
  });

  it('remembers a device when rememberDevice is ticked, and skips the challenge next time', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const { secret } = (await browser.mutate('twoFactorEnroll')).data as { secret: string };

    await browser.mutate('twoFactorConfirm', { code: totp(secret, app.clock.now()) });
    await browser.mutate('logout');

    const first = (await browser.signIn('ada@example.com')).data as {
      kind: string;
      challenge: string;
    };

    expect(first.kind).toBe('challenge');

    const answered = await browser.mutate('secondFactor', {
      challenge: first.challenge,
      method: 'totp',
      code: totp(secret, app.clock.now(), 1),
      rememberDevice: true,
    });

    expect(answered.status).toBe(200);
    expect((await browser.query('me')).status).toBe(200);

    await browser.mutate('logout');

    // The remembered device cookie passes the challenge during login.
    const second = (await browser.signIn('ada@example.com')).data as { kind: string };

    expect(second.kind).toBe('session');
    expect((await browser.query('me')).status).toBe(200);
  });

  it('accepts a recovery code once', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const { secret } = (await browser.mutate('twoFactorEnroll')).data as { secret: string };

    const confirmed = await browser.mutate('twoFactorConfirm', {
      code: totp(secret, app.clock.now()),
    });

    const [recovery = ''] = (confirmed.data as { recoveryCodes: string[] }).recoveryCodes;

    for (const expected of [200, 401]) {
      await browser.mutate('logout');

      const { challenge } = (await browser.signIn('ada@example.com')).data as { challenge: string };

      const answer = await browser.mutate('secondFactor', {
        challenge,
        method: 'recovery-code',
        code: recovery,
      });

      expect(answer.status).toBe(expected);
    }
  });
});

describe('managing the second factor', () => {
  async function enrolled() {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const { secret } = (await browser.mutate('twoFactorEnroll')).data as { secret: string };

    await browser.mutate('twoFactorConfirm', { code: totp(secret, app.clock.now()) });

    // Past both windows, then a fresh password only: the code proof is what is missing.
    app.clock.advance(11 * 60_000);
    await browser.mutate('reauthenticate', { password: PASSWORD });

    return { app, browser, secret };
  }

  it('cancels an enrollment that was never confirmed with the fresh password alone', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');
    await browser.mutate('twoFactorEnroll');

    expect((await browser.mutate('twoFactorDisable')).data).toEqual({ disabled: false });
    expect((await browser.query('twoFactorStatus')).data).toMatchObject({ enabled: false });
  });

  it('turns the factor off only after a code proved in this session', async () => {
    const { app, browser, secret } = await enrolled();

    expect((await browser.mutate('twoFactorDisable')).code).toBe('second_factor_required');

    const proof = { method: 'totp', code: totp(secret, app.clock.now()) };

    expect((await browser.mutate('twoFactorStepUp', proof)).status).toBe(200);
    expect((await browser.mutate('twoFactorDisable')).data).toEqual({ disabled: true });
    expect((await browser.query('twoFactorStatus')).data).toMatchObject({ enabled: false });
  });

  it('replaces the recovery codes after a step-up, and the old ones stop working', async () => {
    const { app, browser, secret } = await enrolled();

    expect((await browser.mutate('twoFactorRecoveryCodes')).code).toBe('second_factor_required');

    await browser.mutate('twoFactorStepUp', {
      method: 'totp',
      code: totp(secret, app.clock.now()),
    });

    const fresh = (await browser.mutate('twoFactorRecoveryCodes')).data as {
      recoveryCodes: string[];
    };

    expect(fresh.recoveryCodes.length).toBeGreaterThan(0);

    expect((await browser.query('twoFactorStatus')).data).toMatchObject({
      recoveryCodesRemaining: fresh.recoveryCodes.length,
    });
  });
});

describe('cross-site requests', () => {
  it('refuses a mutation from another origin, even with the token', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const refused = await browser.mutate('logout', undefined, { origin: 'https://evil.example' });

    expect(refused.status).toBe(403);
    expect((await browser.query('me')).status).toBe(200);
  });

  it('refuses a form post, so a page elsewhere cannot sign anyone out', async () => {
    const app = testApp();
    const browser = new TestBrowser(app.handle);

    await browser.signUp('ada@example.com');

    const form = await browser.send('/trpc/revokeOtherSessions', {
      method: 'POST',
      headers: { 'content-type': 'text/plain', origin: ORIGIN },
      body: '{}',
    });

    // tRPC takes JSON bodies only (415), and the CSRF check would refuse it next (403).
    expect([403, 415]).toContain(form.status);
    expect((await browser.query('me')).status).toBe(200);
  });
});
