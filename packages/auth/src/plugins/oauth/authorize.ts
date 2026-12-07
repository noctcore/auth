/**
 * Starting a flow: the authorization request.
 *
 * Each request mints a 256-bit state (a one-time token in the token store,
 * 10 minutes, filed under a subject of its own so flows in several tabs never
 * replace one another), a 256-bit PKCE verifier and a 256-bit nonce. The
 * store row holds what the callback must trust (the provider, sign-in or
 * link, the linking user and session, the return path); the cookie holds the
 * secrets. The provider builds the URL, and the plugin refuses one that does
 * not carry the state, the configured `redirect_uri` and the S256 challenge.
 *
 * Linking needs a live session of a verified account with fresh
 * authentication, and is refused for a provider the account already holds.
 */
import { authorizationUrlProblem, type OAuthProvider } from './provider';
import { safeReturnPath } from './return-to';
import { limit, providerContext, refused, STATE_PURPOSE, type Runtime } from './runtime';
import { stateCookie, STATE_TTL_MS } from './state';
import { generateToken } from '../../crypto/random';
import type { CookieSpec } from '../../http/cookie';
import { NO_SUCH_USER_ID, type StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import { ok, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

export interface AuthorizeInput {
  /** The provider id. */
  readonly provider: string;
  /** Where to send the browser after the sign-in: an app-relative path from `returnTo.allowed`, else the fallback. */
  readonly returnTo?: string | null;
  /** Keep the session past the browser session. Default false. */
  readonly rememberMe?: boolean;
  readonly meta: RequestMeta;
}

export interface AuthorizeLinkInput<A> {
  /** The signed-in session: linking needs fresh authentication. */
  readonly session: StoredSession<A>;
  readonly provider: string;
  readonly returnTo?: string | null;
  readonly meta: RequestMeta;
}

/** An authorization request: set `cookie`, then redirect the browser to `url`. */
export interface AuthorizationRequest {
  readonly url: string;
  /** Also in `url` and in `cookie`; the callback checks both. */
  readonly state: string;
  /** Also in `cookie`; never send it anywhere else. */
  readonly codeVerifier: string;
  /** The state cookie (`__Host-oauth-state` when secure). */
  readonly cookie: CookieSpec;
}

interface FlowRecord {
  readonly intent: 'login' | 'link';
  readonly returnTo: string;
  readonly rememberMe?: boolean;
  readonly userId?: string;
  readonly sessionId?: string;
}

function findProvider(r: Runtime, id: unknown): OAuthProvider | null {
  // Stryker disable next-line ConditionalExpression: provider ids are strings, so a lookup by a non-string finds nothing either way
  return typeof id === 'string' ? (r.settings.providers.get(id) ?? null) : null;
}

async function start(
  r: Runtime,
  provider: OAuthProvider,
  record: FlowRecord,
  meta: RequestMeta,
): Promise<AuthResult<AuthorizationRequest>> {
  const { core } = r;

  const { token: state } = await core.tokens.issueLink(
    STATE_PURPOSE,
    // Stryker disable next-line StringLiteral: the token subject only has to be unique per flow; no reader looks at its text
    `${NO_SUCH_USER_ID}:oauth:${generateToken(core.random)}`,
    STATE_TTL_MS,
    {
      provider: provider.id,
      intent: record.intent,
      returnTo: record.returnTo,
      // Stryker disable next-line StringLiteral: the callback compares the value to 'yes', so any other text means no
      rememberMe: record.rememberMe === true ? 'yes' : 'no',
      // Stryker disable next-line StringLiteral: the fallback is read only for a login, which never uses the user id
      userId: record.userId ?? '',
      // Stryker disable next-line StringLiteral: the fallback is read only for a login, which never uses the session id
      sessionId: record.sessionId ?? '',
    },
  );

  const secrets = {
    state,
    codeVerifier: generateToken(core.random),
    nonce: generateToken(core.random),
  };

  let url: URL;

  try {
    url = await provider.authorizationUrl(secrets, providerContext(r));
  } catch (error) {
    await core.tokens.redeemLink(STATE_PURPOSE, state);

    core.logger.warn('OAuth provider could not build an authorization request', {
      provider: provider.id,
      error: describeError(error),
    });

    return refused(r, 'oauth_failed', 'provider_unavailable', meta, record.userId);
  }

  const problem = authorizationUrlProblem(url, provider, secrets);

  if (problem) {
    await core.tokens.redeemLink(STATE_PURPOSE, state);

    core.logger.error('OAuth provider built an authorization URL the plugin refuses', {
      provider: provider.id,
      problem,
    });

    return refused(r, 'oauth_failed', `authorization_url_${problem}`, meta, record.userId);
  }

  return ok({
    url: url.toString(),
    state,
    codeVerifier: secrets.codeVerifier,
    cookie: stateCookie(core.cookie, secrets),
  });
}

/** Starts a sign-in through a provider. */
export async function authorize(
  r: Runtime,
  input: AuthorizeInput,
): Promise<AuthResult<AuthorizationRequest>> {
  const { meta } = input;
  const limited = await limit(r, 'authorize-ip', meta.ip, meta);

  if (limited) return limited;

  const provider = findProvider(r, input.provider);

  if (!provider) return refused(r, 'oauth_failed', 'unknown_provider', meta);

  const returnTo = safeReturnPath(input.returnTo, r.settings.allowed) ?? r.settings.fallback;

  return start(
    r,
    provider,
    // Stryker disable next-line StringLiteral: the callback takes any intent other than 'link' as a login
    { intent: 'login', returnTo, rememberMe: input.rememberMe === true },
    meta,
  );
}

/** Starts linking a provider to the signed-in account. */
export async function authorizeLink<A>(
  r: Runtime,
  input: AuthorizeLinkInput<A>,
): Promise<AuthResult<AuthorizationRequest>> {
  const { meta } = input;
  const limited = await limit(r, 'authorize-ip', meta.ip, meta);

  if (limited) return limited;

  const provider = findProvider(r, input.provider);

  if (!provider) return refused(r, 'oauth_failed', 'unknown_provider', meta, input.session.userId);

  const live = await r.core.requireFreshLiveSession(input.session);

  if (!live.ok) return live;

  const session = live.value;
  const user = await r.core.users.findById(session.userId);

  if (!user) return refused(r, 'session_expired', 'user_missing', meta, session.userId);

  // An account whose own address is unverified links nothing (it may be a pre-hijacker's).
  if (!user.emailVerified)
    return refused(r, 'forbidden', 'email_unverified', meta, user.id, 'oauth.link_refused');

  const held = await r.store.listByUser(user.id);

  if (held.some((account) => account.provider === provider.id))
    return refused(
      r,
      'oauth_account_in_use',
      'provider_already_linked',
      meta,
      user.id,
      'oauth.link_refused',
    );

  const returnTo = safeReturnPath(input.returnTo, r.settings.allowed) ?? r.settings.fallback;

  return start(
    r,
    provider,
    { intent: 'link', returnTo, userId: user.id, sessionId: session.id },
    meta,
  );
}
