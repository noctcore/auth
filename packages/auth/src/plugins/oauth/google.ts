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
 * Not supported: limiting sign-in to one Google Workspace domain (the `hd`
 * claim). The `hd` request parameter only preselects an account, so it is
 * not sent either.
 */
import { oidcProvider, type OidcProviderOptions } from './oidc';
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
}

/** Google sign-in (OpenID Connect). */
export function google(options: GoogleProviderOptions): OAuthProvider {
  const id = options.id ?? 'google';

  if (typeof options.clientSecret !== 'string' || options.clientSecret === '')
    throw new AuthConfigError(`google ${id}: clientSecret is required`);

  const settings: OidcProviderOptions = {
    id,
    issuer: GOOGLE_ISSUER,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    redirectUri: options.redirectUri,
    algorithms: ['RS256'],
    // Stryker disable next-line ConditionalExpression: an undefined scopes option falls back to the same default inside oidc
    ...(options.scopes === undefined ? {} : { scopes: options.scopes }),
    // Stryker disable next-line ConditionalExpression: an undefined cacheTtl option falls back to the same default inside oidc
    ...(options.cacheTtl === undefined ? {} : { cacheTtl: options.cacheTtl }),
  };

  return oidcProvider(settings, { issuerAliases: ['accounts.google.com'] });
}
