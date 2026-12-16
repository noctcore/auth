/**
 * Writing a new or ended session, with the CSRF token that goes with it.
 *
 * A session change is a binding change: the CSRF token of the old session
 * (or of the pre-session) stops verifying the moment the new session cookie
 * lands. So every session cookie written here comes with a fresh CSRF cookie
 * bound to the new state, and the token is returned as well. Cookies keep
 * the core's attributes exactly (`__Host-`, `Secure`, `HttpOnly`,
 * `SameSite`, `Path=/`): the specs come from the core and are written as they
 * are.
 */
import {
  AuthConfigError,
  bindCsrfToSession,
  sessionCookieName,
  startCsrfPreSession,
  type CookieSpec,
  type IssuedSession,
  type SameSite,
} from '@noctcore/auth';
import type { TrustedDevice } from '@noctcore/auth/two-factor';
import { sameSiteFor } from './csrf';
import type { ResolvedOptions } from './options';
import type { RequestScope } from './scope';
import type { RequestState } from './state';

/** What `setSession` takes: any `IssuedSession` from a sign-in or a rotation. */
export type SessionToWrite = Pick<IssuedSession<unknown>, 'cookie' | 'deviceCookie' | 'session'>;

/** What else `setSession` writes with the session. */
export interface SessionExtras {
  /**
   * The device a two-factor challenge just remembered
   * (`verifyChallenge(...).trustedDevice`, null when none): its cookie is
   * written with the session's. Only the plugin's result fits the type, so
   * an issued session passed by mistake does not compile.
   */
  readonly trustedDevice?: TrustedDevice | null;
}

/**
 * The cookie writers a guarded action or route gets. Plain functions, safe
 * to destructure: `async ({ setSession }) => ...`.
 */
export interface SessionWriter {
  /**
   * Writes a core `CookieSpec` (such as an OAuth state cookie from
   * `authorizeLink`) with its exact attributes (`httpOnly`, `secure`,
   * `sameSite`, `path`, `maxAge` and any `__Host-` prefix). As a guard rail
   * against app mistakes, refuses malformed names, paths or values, a
   * `sameSite` other than `'lax'`, `'strict'` or `'none'`, a `maxAge` that is
   * not a safe integer (so it never serialises as `1e+21`), and the
   * session, trusted-device, two-factor remembered-device, CSRF and
   * pre-session cookie names with an `AuthConfigError`: use `setSession` or
   * `signOut` for those so the CSRF binding stays in step.
   */
  readonly setCookie: (spec: CookieSpec) => void;
  /**
   * Sets an issued session's cookie and its trusted-device cookie, plus a
   * CSRF cookie bound to it, and returns that token. After a two-factor
   * challenge, pass the remembered device too: `{ trustedDevice }`.
   */
  readonly setSession: (issued: SessionToWrite, extras?: SessionExtras) => { csrfToken: string };
  /**
   * Signs the request's session out through the core (`auth.logout`), clears
   * its cookie, and starts a fresh pre-session with a CSRF token bound to it.
   * When `auth.logout` throws (the core could neither delete the session nor
   * fence it), the cookies are still cleared and the error is thrown; left
   * uncaught, the wrapper answers `internal` (a 500 from a route), with the
   * cleared cookies.
   */
  readonly signOut: () => Promise<{ csrfToken: string }>;
}

/** A cookie that clears the session cookie, for a token the core refused. */
export function blankSessionCookie(options: ResolvedOptions, sameSite: SameSite): CookieSpec {
  return {
    name: options.auth.cookieName,
    value: '',
    attributes: { httpOnly: true, secure: options.secure, sameSite, path: '/', maxAge: 0 },
  };
}

const COOKIE_NAME = /^(?:__(?:Host|Secure)-)?[A-Za-z0-9][A-Za-z0-9_-]*$/u;
const SAME_SITE: readonly unknown[] = ['lax', 'strict', 'none'];

function hasControl(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);

    if (code < 0x20 || code === 0x7f) return true;
  }

  return false;
}

function hasNonPrintableAscii(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);

    if (code < 0x20 || code > 0x7e) return true;
  }

  return false;
}

export function sessionWriter(
  scope: RequestScope,
  options: ResolvedOptions,
  state: RequestState,
): SessionWriter {
  const reserved = new Set([
    options.auth.cookieName,
    options.auth.deviceCookieName ?? sessionCookieName({ name: 'device', secure: options.secure }),
    options.auth.twoFactor?.trustedDeviceCookieName ??
      sessionCookieName({ name: 'two-factor-device', secure: options.secure }),
    options.csrf.cookieName,
    options.csrf.preSessionCookieName,
  ]);

  return {
    setCookie: (spec) => {
      if (!COOKIE_NAME.test(spec.name))
        throw new AuthConfigError(
          'setCookie cookie name must be letters, digits, `_` and `-` with an optional `__Host-` or `__Secure-` prefix',
        );

      if (reserved.has(spec.name))
        throw new AuthConfigError(
          `setCookie cannot write ${spec.name}: use setSession or signOut for the session, device and CSRF cookies`,
        );

      const { path, sameSite, maxAge } = spec.attributes;

      if (!path.startsWith('/') || path.includes(';') || hasNonPrintableAscii(path))
        throw new AuthConfigError(
          'setCookie cookie path must start with `/` and contain only printable ASCII characters without `;`',
        );

      if (!SAME_SITE.includes(sameSite))
        throw new AuthConfigError(`setCookie sameSite must be 'lax', 'strict' or 'none'`);

      if (maxAge !== undefined && !Number.isSafeInteger(maxAge))
        throw new AuthConfigError('setCookie maxAge must be a safe integer');

      if (spec.value.includes(';') || hasControl(spec.value))
        throw new AuthConfigError(
          'setCookie cookie value must contain no `;` or control characters',
        );

      scope.setCookie(spec);
    },

    setSession: (issued, extras) => {
      // The CSRF cookie goes wherever the session cookie goes.
      const csrf = bindCsrfToSession(options, issued.session, issued.cookie.attributes.sameSite);

      const remembered = extras?.trustedDevice?.cookie;

      // Checked before any write: a cookie under one of these names would
      // overwrite the session, the device or the CSRF state it goes with.
      if (remembered !== undefined) {
        const taken = [
          issued.cookie.name,
          issued.deviceCookie.name,
          csrf.cookie.name,
          options.csrf.preSessionCookieName,
        ];

        if (taken.includes(remembered.name))
          throw new AuthConfigError(
            `The remembered device cookie cannot be named ${remembered.name}: it would overwrite another auth cookie`,
          );
      }

      scope.setCookie(issued.cookie);
      scope.setCookie(issued.deviceCookie);

      if (remembered !== undefined) scope.setCookie(remembered);

      scope.setCookie(csrf.cookie);

      return { csrfToken: csrf.token };
    },

    signOut: async () => {
      const sameSite = sameSiteFor(scope, options);

      // The cookies are cleared even when the core could neither delete nor
      // fence the session; the wrapper then answers `internal`.
      const ended = await options.auth.logout({ token: state.token, meta: state.meta }).then(
        ({ cookie }) => ({ cookie, failure: null }),
        (error: unknown) => ({ cookie: blankSessionCookie(options, sameSite), failure: { error } }),
      );

      const fresh = startCsrfPreSession(options, sameSite);

      scope.setCookie(ended.cookie);

      for (const next of fresh.cookies) scope.setCookie(next);

      if (ended.failure) {
        failedSignOuts.set(state, ended.failure.error);

        throw ended.failure.error;
      }

      return { csrfToken: fresh.token };
    },
  };
}

/** The error each request's `signOut` threw after clearing the cookies, keyed on its state. */
const failedSignOuts = new WeakMap<object, unknown>();

/**
 * True when `error` is the one this request's `signOut` threw after clearing
 * the cookies: the action and route wrappers answer it as `internal`, so the
 * cleared cookies reach the browser with the answer.
 */
export function isFailedSignOut(state: RequestState, error: unknown): boolean {
  return failedSignOuts.has(state) && failedSignOuts.get(state) === error;
}
