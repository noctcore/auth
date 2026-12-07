/**
 * @noctcore/auth/oauth: sign in, sign up and link accounts through OAuth 2.0
 * and OpenID Connect providers, without the provider's address ever becoming
 * a way into someone else's account.
 *
 * Plugins add functions, never routes: the app's authorize route calls
 * `authorize` and redirects, its callback route calls `callback` and sets the
 * cookies it returns.
 *
 * - Every flow carries a 256-bit state (bound to the browser by a
 *   `__Host-` cookie and spent once in the token store), a PKCE S256
 *   verifier and, for OIDC, a nonce.
 * - The identity is the provider and its subject, never the address. An
 *   address links to an existing account only when the provider vouches for
 *   it, the account's own address is verified and the account has no second
 *   factor; see Learn, "Account linking". Every link to an existing
 *   account mails its owner (`provider-linked`). Taking the account back (a
 *   password reset, an email revert) removes every link, and so do a password
 *   change and signing out everywhere for an account with a password; before
 *   the sessions are revoked, and again after, failing the flow on an error.
 * - Sessions come from `issueSession` (`via: 'oauth'`), after the
 *   `loginChallenge` hooks, so the two-factor plugin still asks for a factor.
 * - Discovery, keys and the token endpoint go through one HTTP client: HTTPS
 *   only, a timeout, a response size cap, no redirects.
 *
 * ```ts
 * const auth = createAuth({
 *   ...config,
 *   plugins: [
 *     oauth({
 *       store: new PrismaProviderAccountStore(delegates),
 *       providers: [oidc({ id: 'acme', issuer, clientId, clientSecret, redirectUri })],
 *     }),
 *   ],
 * });
 * const request = await auth.oauth.authorize({ provider: 'acme', returnTo: '/app', meta });
 * ```
 *
 * Named providers: `google()`, `github()` and `discord()`, each a plain
 * `OAuthProvider` that only supplies endpoints and the identity, so every
 * rule above applies to them unchanged.
 *
 * Guide: Build, "Generic OIDC", and a setup page per named provider.
 */
import {
  authorize,
  authorizeLink,
  type AuthorizeInput,
  type AuthorizeLinkInput,
} from './authorize';
import { callback, type CallbackInput } from './callback';
import {
  accounts,
  dropLinks,
  providerTokens,
  unlink,
  type ProviderTokensInput,
  type UnlinkInput,
} from './linking';
import { resolveSettings, type OAuthOptions } from './options';
import type { Context, Runtime } from './runtime';
import { stateCookieName } from './state';
import type { SecuringReason } from '../../core/hooks';
import { definePlugin } from '../../core/plugins';
import type { StoredSession } from '../../ports/stores';
import { AuthConfigError } from '../../shared/errors';

export type { AuthorizationRequest, AuthorizeInput, AuthorizeLinkInput } from './authorize';
export type { CallbackInput, CallbackParams, CallbackResult } from './callback';
export { discord } from './discord';
export type { DiscordProviderOptions } from './discord';
export { OAuthError } from './errors';
export { github } from './github';
export type { GitHubProviderOptions } from './github';
export { google, GOOGLE_ISSUER } from './google';
export type { GoogleProviderOptions } from './google';
export type { OAuthHttp } from './http';
export { ID_TOKEN_ALGORITHMS, verifyIdToken } from './jwt';
export type { IdTokenAlgorithm, IdTokenClaims, Jwk, VerifyIdTokenInput } from './jwt';
export type { LinkedAccount, OAuthOutcome, ProviderTokensInput, UnlinkInput } from './linking';
export type { OAuth2ProviderOptions } from './oauth2';
export { oidc } from './oidc';
export type { OidcProviderOptions } from './oidc';
export type { AttemptRule, OAuthOptions } from './options';
export type {
  AuthorizationUrlInput,
  ExchangeInput,
  OAuthProvider,
  ProviderContext,
  ProviderIdentity,
  ProviderTokens,
} from './provider';
export { codeChallenge, exchangeCode } from './token';
export type { ExchangeCodeInput, ExchangedTokens } from './token';
export type {
  ProviderAccountStore,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from '../../ports/provider-accounts';

/**
 * The OAuth plugin. `A` is the app's session attribute type, so the sessions
 * the flows take and issue are typed like the core's.
 */
export function oauth<A = Record<string, never>>(options: OAuthOptions) {
  const settings = resolveSettings(options);
  let runtime: Runtime | null = null;

  return definePlugin({
    id: 'oauth',
    hooks: {
      // Taking the account back removes every way in an intruder may have
      // added, before and after the sessions go; a failure fails the flow.
      secureAccount: async ({ userId, reason }: { userId: string; reason: SecuringReason }) => {
        if (runtime) await dropLinks(runtime, userId, reason);
      },
    },
    flows: (context) => {
      if (runtime) throw new AuthConfigError('oauth: one plugin instance per createAuth');

      const r: Runtime = { core: context as Context, store: options.store, settings };

      runtime = r;

      return {
        /** Starts a sign-in: set `cookie`, then redirect to `url`. */
        authorize: (input: AuthorizeInput) => authorize(r, input),
        /** Starts linking a provider to the signed-in account. Needs fresh authentication. */
        authorizeLink: (input: AuthorizeLinkInput<A>) => authorizeLink(r, input),
        /** Finishes a flow. Set `clearStateCookie` on every answer, and the session cookies on success. */
        callback: (input: CallbackInput<A>) => callback<A>(r, input),
        /** Unlinks a provider. Needs fresh authentication; a passwordless account keeps one. */
        unlink: (input: UnlinkInput<A>) => unlink(r, input),
        /** The signed-in user's linked providers, without tokens. */
        accounts: (session: StoredSession<A>) => accounts(r, session),
        /** The kept provider tokens of the signed-in user, decrypted; null when none are kept. */
        providerTokens: (input: ProviderTokensInput<A>) => providerTokens(r, input),
        /** The state cookie's name, for an app that reads cookies itself. */
        stateCookieName: () => stateCookieName(r.core.cookie),
      };
    },
  });
}
