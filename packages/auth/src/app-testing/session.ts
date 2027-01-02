/**
 * `testSession`: a signed-in session for an app's end-to-end test, without
 * the login form, the captcha or a code.
 *
 * - The session is minted by the core's own issue path (`issueSession`), so
 *   it goes through what every session goes through: the epoch fence, the
 *   `sessionAttributes` hooks and the app's attribute schema, the
 *   `beforeSessionCreate` hooks (the two-factor plugin's enforcement among
 *   them), the disabled-account check, the session cap, the audit row.
 *   A hook that refuses it makes the helper throw with the refusal.
 * - `secondFactor` says where it stands on the second factor: `none` is a
 *   password sign-in (`via: 'password'`), which the two-factor plugin
 *   refuses for a user with a confirmed factor; `verified` is the sign-in a
 *   passed challenge issues (`via: 'second-factor'`), for a user with a
 *   confirmed factor only, with no step-up open; `pending` is a `none`
 *   session whose user then started to enroll (the plugin's `enroll`).
 * - Nothing is added to the app: no route, no flag the app reads. The test
 *   process calls it (a Playwright global setup, a test's `beforeEach`),
 *   with an auth of its own made with `allowTestHelpers: true` on the
 *   stores the app reads; every call checks that flag and `NODE_ENV`.
 *
 * Guide: Build, "Testing your app".
 */
import { assertAuthAllowsHelpers } from '../shared/test-helpers';
import { serializeCookie, type CookieSpec } from '../http/cookie';
import {
  bindCsrfToSession,
  resolveCsrfSettings,
  type CsrfSettingsInput,
} from '../http/csrf-adapter';
import { systemClock } from '../ports/clock';
import type { AuthUser, StoredSession } from '../ports/stores';
import type { RequestMeta } from '../shared/meta';
import { helperMeta, refusedBy, sessionOf, twoFactorFlows, type TestAuth } from './shared';

/** Where a test session stands on the second factor. */
export type TestSecondFactor = 'none' | 'verified' | 'pending';

const SECOND_FACTORS: readonly unknown[] = ['none', 'verified', 'pending'];

export interface TestSessionInput<U extends AuthUser, A> {
  /** The auth your test made with `allowTestHelpers: true`, on the app's stores. */
  readonly auth: TestAuth<U, A>;
  readonly userId: string;
  /**
   * Attributes the session starts from. The app's `sessionAttributes` hooks
   * add theirs after (and win on a key both set) and its schema checks the
   * result, as on any sign-in.
   */
  readonly attributes?: Partial<A>;
  /** Default `none`. */
  readonly secondFactor?: TestSecondFactor;
  /** A remembered session, with a persistent cookie. Default false. */
  readonly rememberMe?: boolean;
  /**
   * The CSRF options your adapter takes (`secrets` and `allowedOrigins`):
   * with them the answer holds the CSRF cookie bound to this session and the
   * token the client echoes in the CSRF header, as after a real sign-in.
   */
  readonly csrf?: CsrfSettingsInput;
  /** The request the sign-in acts as. Default: a documentation address of its own, see `helperMeta`. */
  readonly meta?: Partial<RequestMeta>;
}

/** A cookie in the shape of a Playwright storage state (`browserContext.storageState()`). */
export interface TestStorageCookie {
  readonly name: string;
  readonly value: string;
  readonly domain: string;
  readonly path: string;
  /** Seconds since the epoch; -1 for a browser-session cookie. */
  readonly expires: number;
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: 'Strict' | 'Lax' | 'None';
}

/**
 * A Playwright storage state: `test.use({ storageState })` or
 * `browser.newContext({ storageState })`. The lists are plain arrays, as
 * Playwright's option takes no readonly one.
 */
export interface TestStorageState {
  readonly cookies: TestStorageCookie[];
  readonly origins: [];
}

export interface TestSession<A> {
  /** The session cookie's value. */
  readonly token: string;
  /** The session as the store keeps it. Server-side only, like any stored session. */
  readonly session: StoredSession<A>;
  /**
   * What a browser holds after this sign-in: the session cookie, the
   * trusted-device cookie of the lockout, and the CSRF cookie with `csrf`.
   */
  readonly cookies: readonly CookieSpec[];
  /** Those cookies as one `Cookie` request header, for supertest or `fetch`. */
  readonly cookieHeader: string;
  /** The token for the CSRF header (`x-csrf-token` by default); null without `csrf`. */
  readonly csrfToken: string | null;
  /** With `secondFactor: 'pending'`: the secret to compute codes from (`authenticatorCode`), and the QR code's URI. */
  readonly enrollment: { readonly secret: string; readonly uri: string } | null;
  /** The cookies as a Playwright storage state for the app at `origin` (its host names the cookies' domain). */
  storageState(origin: string): TestStorageState;
}

const SAME_SITE = { lax: 'Lax', strict: 'Strict', none: 'None' } as const;

/** Whether the user has a confirmed factor, as the `secondFactorActive` hooks say (the two-factor plugin's among them). */
async function factorConfirmed<U extends AuthUser, A>(
  auth: TestAuth<U, A>,
  user: U,
): Promise<boolean> {
  for (const hook of auth.context.hooks.secondFactorActive) if (await hook({ user })) return true;

  return false;
}

function storageState(cookies: readonly CookieSpec[], origin: string): TestStorageState {
  const domain = new URL(origin).hostname;
  const now = Math.floor(systemClock.now() / 1000);

  return {
    cookies: cookies.map(({ name, value, attributes }) => ({
      name,
      // As the browser stores it: the value the Set-Cookie header carried.
      value: encodeURIComponent(value),
      domain,
      path: attributes.path,
      expires: attributes.maxAge === undefined ? -1 : now + attributes.maxAge,
      httpOnly: attributes.httpOnly,
      secure: attributes.secure,
      sameSite: SAME_SITE[attributes.sameSite],
    })),
    origins: [],
  };
}

export async function testSession<U extends AuthUser, A>(
  input: TestSessionInput<U, A>,
): Promise<TestSession<A>> {
  const { auth } = input;

  assertAuthAllowsHelpers(auth, 'testSession');

  const secondFactor: unknown = input.secondFactor ?? 'none';

  if (!SECOND_FACTORS.includes(secondFactor))
    throw new Error(`testSession: secondFactor must be one of ${SECOND_FACTORS.join(', ')}`);

  const user = await auth.context.users.findById(input.userId);

  if (!user) throw new Error(`testSession: no user has the id ${input.userId}`);

  const twoFactor = twoFactorFlows(auth);

  if (secondFactor === 'pending' && !twoFactor)
    throw new Error("testSession: secondFactor 'pending' needs the two-factor plugin in the auth");

  if (secondFactor === 'verified' && !(await factorConfirmed(auth, user)))
    throw new Error(
      "testSession: secondFactor 'verified' needs a user with a confirmed factor: make it with testUser({ twoFactor: true })",
    );

  const meta = helperMeta(input.meta);

  const issued = sessionOf(
    'testSession',
    'the sign-in',
    await auth.context.issueSession(user, {
      via: secondFactor === 'verified' ? 'second-factor' : 'password',
      meta,
      ...(input.rememberMe === undefined ? {} : { rememberMe: input.rememberMe }),
      ...(input.attributes === undefined ? {} : { attributes: input.attributes }),
    }),
  );

  let enrollment: TestSession<A>['enrollment'] = null;

  if (secondFactor === 'pending' && twoFactor) {
    const started = await twoFactor.enroll({ session: issued.session, meta });

    if (!started.ok) throw refusedBy('testSession', 'the enrollment', started);

    enrollment = { secret: started.value.secret, uri: started.value.uri };
  }

  const cookies: CookieSpec[] = [issued.cookie, issued.deviceCookie];
  let csrfToken: string | null = null;

  if (input.csrf !== undefined) {
    const { secure, sameSite } = issued.cookie.attributes;
    const csrf = resolveCsrfSettings(input.csrf, secure);
    const bound = bindCsrfToSession({ secure, csrf }, issued.session, sameSite);

    cookies.push(bound.cookie);
    csrfToken = bound.token;
  }

  return {
    token: issued.token,
    session: issued.session,
    cookies,
    cookieHeader: cookies.map((cookie) => serializeCookie(cookie).split(';')[0]).join('; '),
    csrfToken,
    enrollment,
    storageState: (origin) => storageState(cookies, origin),
  };
}
