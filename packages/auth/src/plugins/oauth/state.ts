/**
 * The state cookie: binds a flow to the browser that started it.
 *
 * It holds the state, the PKCE verifier and the nonce, each 256 random bits
 * as hex. It is `HttpOnly`, `Secure` with the `__Host-` prefix whenever the
 * session cookie is secure (so a sibling subdomain cannot set it), `Path=/`,
 * `SameSite=Lax` whatever the session cookie uses (the provider sends the
 * browser back with a top-level GET, which Lax lets through and no
 * cross-site request can forge), and lives 10 minutes. The callback always
 * hands back a blank copy to clear it, on success and on every refusal.
 *
 * Single use is the server's job, not the cookie's: the state is also a
 * one-time token in the token store, spent atomically by the callback.
 */
import { isTokenShape } from '../../crypto/random';
import {
  parseCookieHeader,
  prefixedCookieName,
  type CookieSpec,
  type SessionCookieConfig,
} from '../../http/cookie';

/** Base name of the state cookie; `__Host-` is prepended when the session cookie is secure. */
export const STATE_COOKIE = 'oauth-state';

/** How long a flow lives, in the cookie and in the token store. */
export const STATE_TTL_MS = 10 * 60_000;

export interface FlowSecrets {
  readonly state: string;
  readonly codeVerifier: string;
  readonly nonce: string;
}

export function stateCookieName(config: SessionCookieConfig): string {
  return prefixedCookieName(config, STATE_COOKIE);
}

function cookie(config: SessionCookieConfig, value: string, maxAge: number): CookieSpec {
  return {
    name: stateCookieName(config),
    value,
    attributes: {
      httpOnly: true,
      secure: config.secure ?? true,
      sameSite: 'lax',
      path: '/',
      maxAge,
    },
  };
}

export function stateCookie(config: SessionCookieConfig, secrets: FlowSecrets): CookieSpec {
  const value = `${secrets.state}.${secrets.codeVerifier}.${secrets.nonce}`;

  return cookie(config, value, STATE_TTL_MS / 1000);
}

/** The blank cookie that clears the state cookie. */
export function clearStateCookie(config: SessionCookieConfig): CookieSpec {
  return cookie(config, '', 0);
}

/** The flow's secrets from a `Cookie` header, or null when there is no well-formed state cookie. */
export function readStateCookie(
  config: SessionCookieConfig,
  header: string | null | undefined,
): FlowSecrets | null {
  // Stryker disable next-line StringLiteral: any text without two dots has fewer than three parts and is refused alike
  const parts = (parseCookieHeader(header).get(stateCookieName(config)) ?? '').split('.');

  if (parts.length !== 3 || !parts.every(isTokenShape)) return null;

  const [state, codeVerifier, nonce] = parts as [string, string, string];

  return { state, codeVerifier, nonce };
}
