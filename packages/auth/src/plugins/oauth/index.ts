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
 * - With `tokens: { cipher }`, `refreshProviderTokens` refreshes a linked
 *   account's tokens one call at a time per account (a claim in the counter
 *   store, shared across processes) and stores a rotated refresh token
 *   before it answers; only a revoked grant drops the kept tokens.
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
 * Named providers: `google()`, `entraId()`, `github()` and `discord()`, each a plain
 * `OAuthProvider` that only supplies endpoints and the identity, so every
 * rule above applies to them unchanged.
 *
 * Guide: Build, "Generic OIDC", and a setup page per named provider.
 */
import {
  authorize,
  authorizeLink,
  type AuthorizationRequest,
  type AuthorizeInput,
  type AuthorizeLinkInput,
} from './authorize';
import { callback, type CallbackInput, type CallbackResult } from './callback';
import {
  accounts,
  dropLinks,
  dropProviderTokens,
  providerTokens,
  unlink,
  type LinkedAccount,
  type ProviderTokensInput,
  type UnlinkInput,
} from './linking';
import { resolveSettings, type OAuthOptions } from './options';
import type { ProviderTokens } from './provider';
import { refreshProviderTokens, type ProviderAccessToken } from './refresh';
import type { Context, Runtime } from './runtime';
import { stateCookieName } from './state';
import type { SecuringReason } from '../../core/hooks';
import { definePlugin } from '../../core/plugins';
import { markTestHelper, testHelperName } from '../../shared/test-helpers';
import type { ExportedProviderAccount } from '../../ports/account-export';
import type { StoredProviderAccount } from '../../ports/provider-accounts';
import type { StoredSession } from '../../ports/stores';
import { AuthConfigError, type AuthResult } from '../../shared/errors';

export type { AuthorizationRequest, AuthorizeInput, AuthorizeLinkInput } from './authorize';
export type { CallbackInput, CallbackParams, CallbackResult } from './callback';
export { discord } from './discord';
export type { DiscordProviderOptions } from './discord';
export { entraId, ENTRA_AUTHORITY } from './entra-id';
export type { EntraIdProviderOptions } from './entra-id';
export { OAuthError, TOKEN_ERROR_CODES } from './errors';
export type { TokenErrorCode } from './errors';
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
  RefreshInput,
} from './provider';
export { REFRESH_SKEW_MS } from './refresh';
export type { ProviderAccessToken } from './refresh';
export { OAUTH_STATE_PURPOSE } from './runtime';
export { codeChallenge, exchangeCode, refreshTokens } from './token';
export type { ExchangeCodeInput, ExchangedTokens, RefreshTokensInput } from './token';
export type {
  ProviderAccountStore,
  StoredProviderAccount,
  StoredProviderTokens,
  UnlinkResult,
} from '../../ports/provider-accounts';

/**
 * The flows `oauth()` attaches to `auth.oauth`. `A` is the app's session
 * attribute type, matching `createAuth` and `oauth<A>(...)`.
 */
export interface OAuthFlows<A = Record<string, never>> {
  /** Starts a sign-in: set `cookie`, then redirect to `url`. */
  readonly authorize: (input: AuthorizeInput) => Promise<AuthResult<AuthorizationRequest>>;
  /** Starts linking a provider to the signed-in account. Needs fresh authentication. */
  readonly authorizeLink: (
    input: AuthorizeLinkInput<A>,
  ) => Promise<AuthResult<AuthorizationRequest>>;
  /** Finishes a flow. Set `clearStateCookie` on every answer, and the session cookies on success. */
  readonly callback: (input: CallbackInput<A>) => Promise<CallbackResult<A>>;
  /** Unlinks a provider. Needs fresh authentication; a passwordless account keeps one. */
  readonly unlink: (input: UnlinkInput<A>) => Promise<AuthResult<void>>;
  /** The signed-in user's linked providers, without tokens. */
  readonly accounts: (session: StoredSession<A>) => Promise<AuthResult<LinkedAccount[]>>;
  /** The kept provider tokens of the signed-in user, decrypted; null when none are kept. */
  readonly providerTokens: (
    input: ProviderTokensInput<A>,
  ) => Promise<AuthResult<ProviderTokens | null>>;
  /**
   * A usable access token for the signed-in user's linked account: the kept
   * one while it has more than a minute left, else a new one from the
   * provider, stored (with a rotated refresh token) before it is returned.
   * One refresh per account at a time, across processes sharing the counter
   * store. Needs `tokens: { cipher }`.
   */
  readonly refreshProviderTokens: (
    input: ProviderTokensInput<A>,
  ) => Promise<AuthResult<ProviderAccessToken>>;
  /** The state cookie's name, for an app that reads cookies itself. */
  readonly stateCookieName: () => string;
}

/**
 * The part of a `createAuth` result `oauthFlows` reads to infer the session
 * attribute type `A` and return `auth.oauth` when the plugin is installed.
 */
export interface OAuthCapableAuth<A = Record<string, never>> {
  readonly requireFreshAuth: (session: StoredSession<A>) => AuthResult<void>;
  readonly oauth?: unknown;
}

const OAUTH_FLOW_METHODS = [
  'authorize',
  'authorizeLink',
  'callback',
  'unlink',
  'accounts',
  'providerTokens',
  'refreshProviderTokens',
  'stateCookieName',
] as const;

function isOAuthFlows<A>(value: unknown): value is OAuthFlows<A> {
  if (typeof value !== 'object' || value === null) return false;

  const record = value as Record<string, unknown>;

  return OAUTH_FLOW_METHODS.every((method) => typeof record[method] === 'function');
}

/**
 * The OAuth plugin's flows on an `auth` instance, or null when the plugin was
 * not installed (for example when credentials are optional at startup).
 * Preserves the session attribute type `A` without a cast.
 */
export function oauthFlows<A = Record<string, never>>(
  auth: OAuthCapableAuth<A>,
): OAuthFlows<A> | null {
  if (typeof auth !== 'object' || auth === null || !Object.hasOwn(auth, 'oauth')) return null;

  return isOAuthFlows<A>(auth.oauth) ? auth.oauth : null;
}

/** A link as the account export shows it: the provider's ids and dates, and which tokens are kept. */
function exportedLink(account: StoredProviderAccount): ExportedProviderAccount {
  const accessTokenKept = account.accessToken !== null;

  return {
    provider: account.provider,
    subject: account.subject,
    issuer: account.issuer,
    linkedAt: account.createdAt,
    tokenState: {
      accessTokenKept,
      refreshTokenKept: account.refreshToken !== null,
      accessTokenExpiresAt: accessTokenKept ? account.accessTokenExpiresAt : null,
    },
  };
}

/**
 * The OAuth plugin. `A` is the app's session attribute type, so the sessions
 * the flows take and issue are typed like the core's.
 */
export function oauth<A = Record<string, never>>(options: OAuthOptions) {
  const settings = resolveSettings(options);
  let runtime: Runtime | null = null;

  const plugin = definePlugin({
    id: 'oauth',
    stores: {
      store: options.store,
      // Declared only when given: without it the states are in `stores.tokens`, checked already.
      ...(options.stateStore === undefined ? {} : { stateStore: options.stateStore }),
    },
    hooks: {
      // Taking the account back removes every way in an intruder may have
      // added, before and after the sessions go; a failure fails the flow.
      secureAccount: async ({ userId, reason }: { userId: string; reason: SecuringReason }) => {
        if (runtime) await dropLinks(runtime, userId, reason);
      },
      // A closed account keeps its links (a way to sign in, like its
      // password) but not the provider tokens the app holds for it.
      onAccountDisabled: async ({ userId }: { userId: string }) => {
        if (runtime) await dropProviderTokens(runtime, userId);
      },
      // An erased account loses every link, with its stored tokens.
      onAccountDeleted: async ({ userId }: { userId: string }) => {
        await options.store.unlinkAll(userId);
      },
      // The links, and whether tokens are kept for them: never a token.
      accountExport: async ({ userId }: { userId: string }) => ({
        providerAccounts: (await options.store.listByUser(userId)).map(exportedLink),
      }),
    },
    flows: (context): OAuthFlows<A> => {
      if (runtime) throw new AuthConfigError('oauth: one plugin instance per createAuth');

      const core = context as Context;

      const r: Runtime = {
        core,
        store: options.store,
        states: options.stateStore ? core.tokens.over(options.stateStore) : core.tokens,
        settings,
      };

      runtime = r;

      return {
        authorize: (input) => authorize(r, input),
        authorizeLink: (input) => authorizeLink(r, input),
        callback: (input) => callback<A>(r, input),
        unlink: (input) => unlink(r, input),
        accounts: (session) => accounts(r, session),
        providerTokens: (input) => providerTokens(r, input),
        refreshProviderTokens: (input) => refreshProviderTokens(r, input),
        stateCookieName: () => stateCookieName(r.core.cookie),
      };
    },
  });

  // A provider from `@noctcore/auth/testing` (testOidcProvider) marks the
  // plugin too, so `createAuth` sees it among the plugins and refuses it in
  // production or without `allowTestHelpers: true`.
  const helper = [...settings.providers.values()].map(testHelperName).find(Boolean);

  return helper === undefined ? plugin : markTestHelper(plugin, helper);
}
