/**
 * Finishing a flow: the provider sent the browser back.
 *
 * In order, each refusal an `oauth_failed` with the state cookie cleared:
 *
 * 1. one hit on the per-IP window;
 * 2. the state cookie must be there and well formed, and its state must
 *    equal the `state` parameter (constant time): a callback the browser did
 *    not start (login CSRF, a link sent to a victim) stops here;
 * 3. the cookie's state is spent in its store whatever happens next,
 *    so a flow is used once, and must be live (10 minutes) and name the
 *    provider of this callback;
 * 4. an `error` parameter from the provider ends the flow;
 * 5. the provider exchanges the code with this flow's PKCE verifier and nonce
 *    and checks what it got back; its error is logged by name, never shown;
 * 6. one hit on the per-account window, keyed on the provider subject;
 * 7. the sign-in or link decision (see `linking.ts`).
 *
 * Every parameter must appear once: a repeated `state` or `code` is refused,
 * not resolved. A store or hook that throws on the way is logged and answered
 * with `oauth_failed` (`internal_error`), the state cookie still cleared.
 */
import { OAuthError } from './errors';
import { checkedIdentity, type ProviderIdentity } from './provider';
import { linkIdentity, loginWithIdentity, type OAuthOutcome } from './linking';
import {
  limit,
  providerAccountKey,
  providerContext,
  refused,
  OAUTH_STATE_PURPOSE,
  type Runtime,
} from './runtime';
import { clearStateCookie, readStateCookie } from './state';
import { secretsEqual } from '../../crypto/hash';
import type { CookieSpec } from '../../http/cookie';
import type { StoredSession } from '../../ports/stores';
import { describeError } from '../../shared/describe-error';
import { externalReason, fail, type AuthResult } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';

/** The callback's query: a `URLSearchParams`, or a record such as a framework's parsed query. */
export type CallbackParams = URLSearchParams | Readonly<Record<string, unknown>>;

export interface CallbackInput<A> {
  /** The provider id of the callback route. */
  readonly provider: string;
  /** The callback URL's query parameters. */
  readonly params: CallbackParams;
  /** The request's `Cookie` header. */
  readonly cookieHeader: string | null | undefined;
  /** The caller's session, if any: a link flow must finish in the session that started it. */
  readonly session?: StoredSession<A> | null;
  readonly meta: RequestMeta;
}

/** The outcome, and the blank cookie that clears the state cookie: set it on every answer. */
export type CallbackResult<A> = AuthResult<OAuthOutcome<A>> & {
  readonly clearStateCookie: CookieSpec;
};

const MAX_CODE_LENGTH = 4096;
const REASON_PATTERN = /^[a-z0-9_]{1,64}$/u;

/** The parameter when it appears exactly once as a string, else null. */
function param(params: CallbackParams, name: string): string | null {
  if (params instanceof URLSearchParams) {
    const values = params.getAll(name);

    return values.length === 1 ? (values[0] as string) : null;
  }

  const value = Object.hasOwn(params, name) ? params[name] : undefined;

  return typeof value === 'string' ? value : null;
}

function present(params: CallbackParams, name: string): boolean {
  return params instanceof URLSearchParams ? params.has(name) : Object.hasOwn(params, name);
}

async function finish<A>(
  r: Runtime,
  input: CallbackInput<A>,
): Promise<AuthResult<OAuthOutcome<A>>> {
  const { core } = r;
  const { meta, params } = input;
  const limited = await limit(r, 'callback-ip', r.core.throttle.ipKey(meta.ip), meta);

  if (limited) return limited;

  const secrets = readStateCookie(core.cookie, input.cookieHeader);

  if (!secrets) return refused(r, 'oauth_failed', 'state_cookie_missing', meta);

  // Spent first, whatever the answer: a flow that was tampered with is over.
  const redeemed = await r.states.redeemLink(OAUTH_STATE_PURPOSE, secrets.state);
  const state = param(params, 'state');

  if (state === null || !secretsEqual(state, secrets.state))
    return refused(r, 'oauth_failed', 'state_mismatch', meta);
  if (redeemed.status !== 'valid')
    return refused(r, 'oauth_failed', `state_${redeemed.status}`, meta);

  const record = redeemed.data;
  const provider = r.settings.providers.get(String(input.provider));

  if (!provider || record['provider'] !== provider.id)
    return refused(r, 'oauth_failed', 'provider_mismatch', meta);
  if (present(params, 'error')) return refused(r, 'oauth_failed', 'provider_error', meta);

  const code = param(params, 'code');

  if (code === null || code.length === 0 || code.length > MAX_CODE_LENGTH)
    return refused(r, 'oauth_failed', 'code_missing', meta);

  const issuer = present(params, 'iss') ? param(params, 'iss') : null;

  if (present(params, 'iss') && issuer === null)
    return refused(r, 'oauth_failed', 'issuer_mismatch', meta);

  let identity: ProviderIdentity | null;

  try {
    identity = checkedIdentity(
      await provider.exchange(
        { code, codeVerifier: secrets.codeVerifier, nonce: secrets.nonce, issuer },
        providerContext(r, provider),
      ),
    );
  } catch (error) {
    // A provider's own reason is kept for the audit row only when it reads
    // like one and not like a result code.
    const reason =
      error instanceof OAuthError && REASON_PATTERN.test(error.reason)
        ? externalReason(error.reason, 'exchange_failed')
        : 'exchange_failed';

    core.logger.warn('OAuth code exchange refused', {
      provider: provider.id,
      reason,
      error: error instanceof Error ? error.name : typeof error,
    });

    return refused(r, 'oauth_failed', reason, meta);
  }

  if (!identity) return refused(r, 'oauth_failed', 'identity_invalid', meta);

  const perAccount = await limit(
    r,
    'account',
    providerAccountKey(r, provider.id, identity.subject),
    meta,
  );

  if (perAccount) return perAccount;

  // The record is the plugin's own (authorize.ts writes every field).
  const returnTo = String(record['returnTo']);
  const ref = { id: provider.id, issuer: provider.issuer ?? null };

  if (record['intent'] === 'link')
    return linkIdentity(r, {
      provider: ref,
      identity,
      session: input.session,
      userId: String(record['userId']),
      sessionId: String(record['sessionId']),
      returnTo,
      meta,
    });

  return loginWithIdentity(r, {
    provider: ref,
    identity,
    rememberMe: record['rememberMe'] === 'yes',
    returnTo,
    meta,
  });
}

/** Finishes a flow. Set `clearStateCookie` on the response whatever the result. */
export async function callback<A>(r: Runtime, input: CallbackInput<A>): Promise<CallbackResult<A>> {
  const clear = clearStateCookie(r.core.cookie);

  try {
    return { ...(await finish(r, input)), clearStateCookie: clear };
  } catch (error) {
    // The state may already be spent: the browser must still drop its cookie.
    r.core.logger.error('oauth: the callback failed', { error: describeError(error) });

    return { ...fail('oauth_failed', 'internal_error'), clearStateCookie: clear };
  }
}
