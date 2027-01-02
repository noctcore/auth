// A245: the test captcha passing a token other than its fixed one.
//
// `testCaptcha()` lets an end-to-end suite get past the captcha on the
// sign-up, login, reset and resend doors with one fixed token, so the suite
// needs no widget and no provider call. A verifier that passed anything close
// to it (the token in another case, with whitespace around it, a prefix of it,
// a lookalike letter, a value that turns into it as a string) or anything at
// all under production would be a captcha that lets bots through. So it
// compares the token as a string, in constant time, against the one it was
// made with, and answers `reject` to everything else, and to every token once
// `NODE_ENV` says production.
//
// Stopped by: app-testing/captcha.ts (`verify` passes only a string equal to
//   the fixed token by `secretsEqual`, and never under `NODE_ENV`
//   production), core/auth-core.ts (`checkCaptcha` refuses every verdict but
//   `pass` with `captcha_failed`), shared/test-helpers.ts (`createAuth`
//   refuses a config holding the test captcha without `allowTestHelpers:
//   true`, or under production).
// Learn: Captcha (/auth/learn/captcha/)
import { afterEach, describe, expect, it, vi } from 'vitest';

import { TEST_CAPTCHA_TOKEN, testCaptcha } from '../../src/testing-entry';
import { assertTestHelpers } from '../../src/shared/test-helpers';
import { EMAIL, meta, PASSWORD, setup } from './support';

afterEach(() => {
  vi.unstubAllEnvs();
});

const NEAR_MISSES: readonly unknown[] = [
  undefined,
  null,
  '',
  TEST_CAPTCHA_TOKEN.toUpperCase(),
  ` ${TEST_CAPTCHA_TOKEN}`,
  `${TEST_CAPTCHA_TOKEN} `,
  `${TEST_CAPTCHA_TOKEN}\n`,
  TEST_CAPTCHA_TOKEN.slice(0, -1),
  `${TEST_CAPTCHA_TOKEN}x`,
  // A Cyrillic "е" in place of the Latin one.
  TEST_CAPTCHA_TOKEN.replace('e', '\u0435'),
  // The same letters after a Unicode normalization would not make it equal either.
  TEST_CAPTCHA_TOKEN.normalize('NFKD').replace('-', '\u2010'),
  [TEST_CAPTCHA_TOKEN],
  { toString: () => TEST_CAPTCHA_TOKEN },
  new String(TEST_CAPTCHA_TOKEN),
  42,
];

describe('A245: the test captcha passing a token other than its fixed one', () => {
  it('refuses every near miss on the verifier itself, and passes the fixed token', async () => {
    const captcha = testCaptcha();

    for (const token of NEAR_MISSES)
      expect(await captcha.verify(token as string, { door: 'login' })).toBe('reject');

    expect(await captcha.verify(TEST_CAPTCHA_TOKEN, { door: 'login' })).toBe('pass');
  });

  it('refuses every near miss at the doors, as captcha_failed, and creates nothing', async () => {
    const { auth, stores } = setup({ captcha: testCaptcha() });

    for (const token of NEAR_MISSES) {
      const input = { email: EMAIL, password: PASSWORD, meta: meta() };
      const withToken = token === undefined ? input : { ...input, captchaToken: token as string };

      expect(await auth.register(withToken)).toMatchObject({ ok: false, code: 'captcha_failed' });
      expect(await auth.login(withToken)).toMatchObject({ ok: false, code: 'captcha_failed' });

      expect(await auth.requestPasswordReset(withToken)).toMatchObject({
        ok: false,
        code: 'captcha_failed',
      });
    }

    expect(await stores.users.findCredentialByEmail(EMAIL as never)).toBeNull();

    expect(
      await auth.register({
        email: EMAIL,
        password: PASSWORD,
        captchaToken: TEST_CAPTCHA_TOKEN,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });

  it('with a token of its own, the default token no longer passes', async () => {
    const captcha = testCaptcha({ token: 'suite-token' });

    expect(await captcha.verify(TEST_CAPTCHA_TOKEN, { door: 'register' })).toBe('reject');
    expect(await captcha.verify('suite-token', { door: 'register' })).toBe('pass');
  });

  it('refuses the fixed token too once NODE_ENV says production', async () => {
    const captcha = testCaptcha();

    vi.stubEnv('NODE_ENV', 'PRODUCTION');

    expect(await captcha.verify(TEST_CAPTCHA_TOKEN, { door: 'login' })).toBe('reject');
    expect(captcha.checks.at(-1)).toEqual({ door: 'login', verdict: 'reject' });
  });

  it('cannot be configured without allowTestHelpers, or under production', () => {
    const captcha = testCaptcha();

    expect(() => assertTestHelpers({ captcha }, false)).toThrow(
      /the config holds testCaptcha from @noctcore\/auth\/testing/u,
    );

    // A spread copy keeps the mark.
    expect(() => assertTestHelpers({ captcha: { ...captcha } }, false)).toThrow(
      /the config holds testCaptcha/u,
    );

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => assertTestHelpers({ captcha, allowTestHelpers: true }, false)).toThrow(
      /the config holds testCaptcha from @noctcore\/auth\/testing and NODE_ENV is production/u,
    );
  });
});
