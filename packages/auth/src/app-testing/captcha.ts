/**
 * A captcha verifier for tests: it passes one fixed token and refuses every
 * other, so a suite can get past the captcha on the login, sign-up, reset
 * and resend doors without a widget or a provider call, and still sees the
 * refusal a missing or wrong token gets.
 *
 * - The token is compared in constant time, as a string: a missing token, a
 *   non-string, one that differs by a letter's case, surrounding whitespace,
 *   a prefix or a lookalike character is `reject`, never `pass`.
 * - It is a test helper (shared/test-helpers.ts): made under `NODE_ENV`
 *   production it throws, `createAuth` refuses a config holding it in
 *   production or without `allowTestHelpers: true`, and it answers `reject`
 *   to every token once `NODE_ENV` says production.
 *
 * Guide: Build, "Testing your app"; Learn, "Captcha".
 */
import { assertHelperRuns, markTestHelper } from '../shared/test-helpers';
import { secretsEqual } from '../crypto/hash';
import type { CaptchaDoor, CaptchaVerdict, CaptchaVerifier } from '../ports/captcha';
import { AuthConfigError } from '../shared/errors';
import { isProductionEnv } from '../shared/node-env';

/** The token `testCaptcha()` passes unless it is given another. */
export const TEST_CAPTCHA_TOKEN = 'noctcore-test-captcha-pass';

export interface TestCaptchaOptions {
  /** The one token that passes. Default `TEST_CAPTCHA_TOKEN`. */
  readonly token?: string;
}

/** The verifier, with the token it passes and every check it answered. */
export interface TestCaptcha extends CaptchaVerifier {
  /** The one token that passes: send it as the flows' `captchaToken`. */
  readonly token: string;
  /** Each check in order: the door, and whether it passed. Never the token. */
  readonly checks: ReadonlyArray<{ readonly door: CaptchaDoor; readonly verdict: CaptchaVerdict }>;
}

export function testCaptcha(options: TestCaptchaOptions = {}): TestCaptcha {
  assertHelperRuns('testCaptcha');

  const fixed: unknown = options.token ?? TEST_CAPTCHA_TOKEN;

  if (typeof fixed !== 'string' || fixed.length === 0)
    throw new AuthConfigError('testCaptcha: token must be a non-empty string');

  const checks: Array<{ door: CaptchaDoor; verdict: CaptchaVerdict }> = [];

  const verifier: TestCaptcha = {
    token: fixed,
    checks,
    verify(token: unknown, context: { readonly door: CaptchaDoor }): Promise<CaptchaVerdict> {
      const verdict: CaptchaVerdict =
        !isProductionEnv() && typeof token === 'string' && secretsEqual(token, fixed)
          ? 'pass'
          : 'reject';

      checks.push({ door: context.door, verdict });

      return Promise.resolve(verdict);
    },
  };

  return markTestHelper(verifier, 'testCaptcha');
}
