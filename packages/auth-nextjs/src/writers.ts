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
   * Sets an issued session's cookie and its trusted-device cookie, plus a
   * CSRF cookie bound to it, and returns that token. After a two-factor
   * challenge, pass the remembered device too: `{ trustedDevice }`.
   */
  readonly setSession: (issued: SessionToWrite, extras?: SessionExtras) => { csrfToken: string };
  /**
   * Signs the request's session out through the core (`auth.logout`), clears
   * its cookie, and starts a fresh pre-session with a CSRF token bound to it.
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

export function sessionWriter(
  scope: RequestScope,
  options: ResolvedOptions,
  state: RequestState,
): SessionWriter {
  return {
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
      const { cookie } = await options.auth.logout({ token: state.token, meta: state.meta });
      const fresh = startCsrfPreSession(options, sameSiteFor(scope, options));

      scope.setCookie(cookie);

      for (const next of fresh.cookies) scope.setCookie(next);

      return { csrfToken: fresh.token };
    },
  };
}
