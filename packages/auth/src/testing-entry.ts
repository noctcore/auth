/**
 * @noctcore/auth/testing: the conformance suite every store adapter must pass,
 * in-memory stores that pass it, fakes for unit tests, and the helpers an
 * app's end-to-end suite signs in with (`testSession`, `testUser`,
 * `testCaptcha`, `testOidcProvider`, `authenticatorCode`). Never for
 * production: loading it is recorded, and `createAuth` then refuses to start
 * without `allowTestHelpers: true`, and refuses under `NODE_ENV` production.
 *
 * The kit (src/testing) builds on the stores and primitives only; the
 * helpers (src/app-testing) drive a `createAuth` result through its flows, so
 * they sit above every layer, and this file, like the package barrel, joins
 * the two.
 *
 * Guide: Build, "Testing your app".
 */
export * from './testing/index';
export { authenticatorCode } from './app-testing/authenticator';
export {
  testCaptcha,
  TEST_CAPTCHA_TOKEN,
  type TestCaptcha,
  type TestCaptchaOptions,
} from './app-testing/captcha';
export {
  testOidcProvider,
  type TestOidcAlgorithm,
  type TestOidcProvider,
  type TestOidcProviderInput,
  type TestOidcProviderOptions,
  type TestOidcUser,
} from './app-testing/oidc-provider';
export {
  testSession,
  type TestSecondFactor,
  type TestSession,
  type TestSessionInput,
  type TestStorageCookie,
  type TestStorageState,
} from './app-testing/session';
export type { TestAuth } from './app-testing/shared';
export { testUser, type TestUser, type TestUserInput } from './app-testing/user';
