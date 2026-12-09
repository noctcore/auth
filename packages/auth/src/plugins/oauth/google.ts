/**
 * Google, through the generic OpenID Connect provider at the issuer
 * `https://accounts.google.com`: discovery, the key set, the ID token
 * checks, PKCE S256 and the `redirect_uri` are the same code as `oidc()`.
 *
 * - The subject is the ID token's `sub`, never the address.
 * - The address counts as vouched only when `email_verified` is the boolean
 *   `true`.
 * - Google documents two spellings of its issuer in ID tokens,
 *   `https://accounts.google.com` and `accounts.google.com`; both are
 *   accepted, each exactly, and accounts store the https one.
 *
 * - `issuer` points the provider at another issuer (a local stand-in for
 *   tests). Discovery, the key set and every endpoint then come from that
 *   issuer, the ID token's `iss` must equal it exactly (the
 *   `accounts.google.com` spelling is no longer accepted) and accounts store
 *   it, so an account made at a stand-in never signs in at Google.
 *
 * Not supported: limiting sign-in to one Google Workspace domain (the `hd`
 * claim). The `hd` request parameter only preselects an account, so it is
 * not sent either.
 */
import { oidcProvider, type OidcProviderOptions } from './oidc';
import { checkBaseUrl } from './base-url';
import type { OAuthProvider } from './provider';
import type { Duration } from '../../shared/duration';
import { AuthConfigError } from '../../shared/errors';

export const GOOGLE_ISSUER = 'https://accounts.google.com';

export interface GoogleProviderOptions {
  /** The provider id in your routes. Default `google`. */
  readonly id?: string;
  readonly clientId: string;
  /** Sent as HTTP Basic credentials to the token endpoint. */
  readonly clientSecret: string;
  /** The one authorized redirect URI of the OAuth client: an absolute https URL (http only on localhost). */
  readonly redirectUri: string;
  /** Default `['openid', 'email']`. Must include `openid`. */
  readonly scopes?: readonly string[];
  /** How long the discovery document and key set are cached. Default 1 h, at most 24 h. */
  readonly cacheTtl?: Duration;
  /**
   * The issuer to use instead of `https://accounts.google.com`, for a local
   * stand-in in end-to-end tests. Checked when the provider is created, on
   * the parsed URL: https, or plain http only on a loopback host
   * (`localhost`, `127.0.0.0/8`, `[::1]`); no user name, password, query, fragment,
   * space or control character; trailing slashes are removed. The discovery document is read
   * from `<issuer>/.well-known/openid-configuration` and its `issuer` must
   * equal this value exactly; its endpoints must be https, or plain http on
   * this issuer's origin. The ID token's `iss` must equal it exactly (the
   * `accounts.google.com` spelling is accepted only for Google's issuer), and
   * accounts store it as their issuer. Default `https://accounts.google.com`.
   */
  readonly issuer?: string;
}

/** Google sign-in (OpenID Connect). */
export function google(options: GoogleProviderOptions): OAuthProvider {
  const id = options.id ?? 'google';

  if (typeof options.clientSecret !== 'string' || options.clientSecret === '')
    throw new AuthConfigError(`google ${id}: clientSecret is required`);

  const issuer =
    options.issuer === undefined
      ? GOOGLE_ISSUER
      : checkBaseUrl(`google ${id}: issuer`, options.issuer);

  const custom = issuer !== GOOGLE_ISSUER;

  const settings: OidcProviderOptions = {
    id,
    issuer,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    redirectUri: options.redirectUri,
    algorithms: ['RS256'],
    ...(options.scopes === undefined ? {} : { scopes: options.scopes }),
    ...(options.cacheTtl === undefined ? {} : { cacheTtl: options.cacheTtl }),
  };

  // Google's other spelling names Google: an ID token from another issuer must carry that issuer.
  return custom
    ? oidcProvider(settings, { loopbackOrigins: [new URL(issuer).origin] })
    : oidcProvider(settings, { issuerAliases: ['accounts.google.com'] });
}
