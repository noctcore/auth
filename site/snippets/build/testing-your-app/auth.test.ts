import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  authenticatorCode,
  manualClock,
  memoryStores,
  MemoryProviderAccountStore,
  MemoryTwoFactorStore,
  plainHasher,
  recordingMailer,
  testCaptcha,
  testOidcProvider,
  testSession,
  testUser,
} from '@noctcore/auth/testing';
import { buildAuth } from './auth.ts';

const REDIRECT = 'https://app.example/auth/callback/test-oidc';
const meta = { ip: '203.0.113.7', userAgent: 'test' };

/** The app's own auth, on memory stores and fakes, with the test captcha and identity provider. */
function testAuth() {
  const clock = manualClock(Date.UTC(2030, 0, 1));
  const mailer = recordingMailer();
  const captcha = testCaptcha();
  const idp = testOidcProvider({ now: () => clock.now() });

  const auth = buildAuth({
    stores: {
      ...memoryStores(clock),
      twoFactor: new MemoryTwoFactorStore(),
      providerAccounts: new MemoryProviderAccountStore(),
    },
    hasher: plainHasher(),
    mailer,
    secret: 'test-auth-secret-that-is-32-bytes-or-more',
    totpKey: new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 73 + 19) % 256)),
    captcha,
    providers: [idp.provider({ redirectUri: REDIRECT })],
    clock,
    allowTestHelpers: true,
  });

  return { auth, clock, mailer, captcha, idp };
}

test('unit: a sign-up mails the address a verification code', async () => {
  const { auth, mailer, captcha } = testAuth();

  await auth.register({
    email: 'ada@example.com',
    password: 'correct horse battery staple',
    captchaToken: captcha.token,
    meta,
  });
  await auth.flush();

  assert.deepEqual(
    mailer.sent.map((mail) => [mail.type, mail.to]),
    [['verify-email', 'ada@example.com']],
  );
});

test('integration: testSession signs a testUser in, and the cookie validates', async () => {
  const { auth, captcha } = testAuth();
  const user = await testUser({
    auth,
    email: 'ada@example.com',
    verified: true,
    captchaToken: captcha.token,
  });
  const signed = await testSession({ auth, userId: user.id });

  assert.equal(user.user.emailVerified, true);

  const validated = await auth.validateRequest({ token: signed.token, meta });

  assert.ok(validated.ok);
  assert.equal(validated.value.userId, user.id);
});

test('integration: a testUser with a factor passes the login challenge with authenticatorCode', async () => {
  const { auth, clock, captcha } = testAuth();
  const user = await testUser({
    auth,
    email: 'ada@example.com',
    twoFactor: true,
    captchaToken: captcha.token,
  });

  const login = await auth.login({
    email: user.email,
    password: user.password,
    captchaToken: captcha.token,
    meta,
  });

  assert.ok(login.ok && login.value.kind === 'challenge');

  const passed = await auth.twoFactor.verifyChallenge({
    challenge: login.value.challenge,
    proof: { kind: 'totp', code: authenticatorCode(user.totpSecret ?? '', clock.now()) },
    meta,
  });

  assert.equal(passed.ok, true);
});

test('integration: the test captcha passes its own token only', async () => {
  const { auth, captcha } = testAuth();
  const input = { email: 'ada@example.com', password: 'correct horse battery staple', meta };

  const refused = await auth.register({ ...input, captchaToken: 'another-token' });

  assert.deepEqual(refused, { ok: false, code: 'captcha_failed', reason: 'captcha_rejected' });
  assert.equal((await auth.register({ ...input, captchaToken: captcha.token })).ok, true);
});

test('integration: a sign-in through the test identity provider makes an account', async () => {
  const { auth, idp } = testAuth();

  idp.setUser({ sub: 'user-1', email: 'grace@example.com' });

  const started = await auth.oauth.authorize({ provider: 'test-oidc', meta });

  assert.ok(started.ok);

  // The provider's sign-in and consent screen, as one call: the URL the browser comes back to.
  const callback = idp.approve(started.value.url);
  const done = await auth.oauth.callback({
    provider: 'test-oidc',
    params: Object.fromEntries(callback.searchParams),
    cookieHeader: `${started.value.cookie.name}=${started.value.cookie.value}`,
    session: null,
    meta,
  });

  assert.ok(done.ok && done.value.kind === 'session');
});
