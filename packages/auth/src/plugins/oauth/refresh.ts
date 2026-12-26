/**
 * A fresh access token for the signed-in user's linked provider account,
 * refreshed with the kept refresh token when the stored one is stale.
 *
 * - The account is the session user's own: the session is read through
 *   `requireActingSession` (live, still the same user's, an account the app
 *   has not disabled), and the account is looked up among that user's links
 *   only. A ciphertext from another account does not open (sealed-tokens.ts).
 * - A kept access token with more than `REFRESH_SKEW_MS` left is returned as
 *   it is. One whose expiry the provider did not give is returned as it is
 *   for `UNDATED_FRESH_MS` after a refresh stored it, and refreshed after
 *   that; one that expires sooner is refreshed.
 * - One refresh per account at a time, across every process on the same
 *   counter store: a refresh first claims the account there (an atomic
 *   increment). A call that finds the claim held makes no provider call: it
 *   waits until the claim is released or lapses, looking again after
 *   `POLL_MS` and then at doubling gaps of at most `MAX_POLL_MS`, and answers
 *   with the tokens the refresh stored. The claim lapses after twice the HTTP
 *   timeout plus `CLAIM_MARGIN_MS`, so a process that dies holding it blocks
 *   nobody for longer. The provider calls themselves are limited per account
 *   (`perRefresh`): a call that waited for a refresh which stored nothing
 *   answers `rate_limited` too while that limit is spent.
 * - Every answer with a token after the claim (the refresh's own, tokens
 *   another refresh or a sign-in stored, a waiting call's) reads the account's
 *   disabled state again first, so a disable that landed after the session
 *   check gets no token.
 * - The new tokens are stored before the access token is returned, unless
 *   a sign-in stored tokens meanwhile (kept in their place, below). A
 *   provider that sends no new refresh token keeps the old one in use.
 * - A provider that says the grant is revoked (`invalid_grant`): the kept
 *   tokens are dropped, the link stays, and the answer is
 *   `oauth_reconnect_required` until a sign-in through the provider stores
 *   new ones. Any other failure (an outage, a timeout, a malformed answer)
 *   leaves the kept tokens as they were and answers `oauth_failed`.
 * - New tokens are written, and revoked ones dropped, only over the tokens
 *   the refresh read, on the row of the same user: through the store's
 *   `replaceTokens` in one atomic step, or, on a store without it, by reading
 *   the row again just before `setTokens`, keyed on the provider and the
 *   subject only. Between those two, a sign-in's tokens are overwritten, and
 *   a relink of the subject to another user gets this refresh's tokens (which
 *   do not open for that user) or, on a revoked grant or a disabled account,
 *   loses its own. Tokens a sign-in stored before that read are kept.
 * - No token reaches an audit row, a log line or an error. An `oauth.failed`
 *   row of a refusal for a linked account names its provider.
 */
import { GRANT_REVOKED } from './token';
import { OAuthError, REASON_PATTERN } from './errors';
import { liveOwner, unreadableTokens, type ProviderTokensInput } from './linking';
import { checkedProviderTokens, type ProviderTokens } from './provider';
import {
  limit,
  limitSpent,
  providerAccountKey,
  providerContext,
  refused,
  type Runtime,
} from './runtime';
import { NO_TOKENS, openTokens, sealTokens } from './sealed-tokens';
import { DISABLED_REASON } from '../../core/hooks';
import { secretsEqual } from '../../crypto/hash';
import type { StoredProviderAccount, StoredProviderTokens } from '../../ports/provider-accounts';
import type { SecretCipher } from '../../ports/two-factor';
import { describeError } from '../../shared/describe-error';
import {
  AuthConfigError,
  ok,
  type AuthErrorCode,
  type AuthFailure,
  type AuthResult,
} from '../../shared/errors';
import { isStorableText } from '../../shared/text';

/** An access token a provider issued for the signed-in user's linked account. */
export interface ProviderAccessToken {
  readonly accessToken: string;
  /** ms since the epoch, or null when the provider did not say. */
  readonly accessTokenExpiresAt: number | null;
}

/** A kept access token that expires within this is refreshed: a minute. */
export const REFRESH_SKEW_MS = 60_000;

/** How long an access token refreshed without an expiry is answered without another refresh: a minute. */
export const UNDATED_FRESH_MS = 60_000;

/** The HTTP requests one refresh may send, each within the timeout: discovery, then the token endpoint. */
const REFRESH_REQUESTS = 2;

/** What a refresh claim lasts beyond those requests. */
const CLAIM_MARGIN_MS = 10_000;

/** When a call waiting for another refresh of the account first looks again. */
const POLL_MS = 100;

/** The longest gap between two looks of a waiting call: each gap doubles up to this. */
const MAX_POLL_MS = 1_000;

type Answer = AuthResult<ProviderAccessToken>;

/** One call's refresh of one linked account. */
interface Refresh {
  readonly r: Runtime;
  readonly cipher: SecretCipher;
  readonly userId: string;
  readonly provider: string;
  /** The account's keyed hash, which its claim and freshness mark are keyed on. */
  readonly key: string;
}

/** How long a refresh claim lasts: the HTTP timeout for each request, plus the margin. */
function claimMs(r: Runtime): number {
  return REFRESH_REQUESTS * r.settings.httpSettings.timeoutMs + CLAIM_MARGIN_MS;
}

/** The same ciphertext, or both absent. */
function sameCiphertext(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return a === null && b === null;

  return secretsEqual(a, b);
}

/** The same stored tokens: the same ciphertexts and expiry. */
function sameTokens(a: StoredProviderTokens, b: StoredProviderTokens): boolean {
  return (
    sameCiphertext(a.accessToken, b.accessToken) &&
    sameCiphertext(a.refreshToken, b.refreshToken) &&
    a.accessTokenExpiresAt === b.accessTokenExpiresAt
  );
}

/** The tokens of a row, as they are compared. */
const tokensOf = (row: StoredProviderAccount): StoredProviderTokens => ({
  accessToken: row.accessToken,
  refreshToken: row.refreshToken,
  accessTokenExpiresAt: row.accessTokenExpiresAt,
});

/** The answer carrying `tokens`' access token, never the refresh token. */
const accessAnswer = (tokens: ProviderTokens): Answer =>
  ok({ accessToken: tokens.accessToken, accessTokenExpiresAt: tokens.accessTokenExpiresAt });

/** The audit row of a refusal for the linked account, naming its provider. */
const refusedFor = (call: Refresh, code: AuthErrorCode, reason: string) =>
  refused(call.r, code, reason, undefined, call.userId, 'oauth.failed', {
    provider: call.provider,
  });

const notLinked = (call: Refresh) => refusedFor(call, 'forbidden', 'not_linked');

const reconnect = (call: Refresh, reason: string) =>
  refusedFor(call, 'oauth_reconnect_required', reason);

const disabled = (call: Refresh) => refusedFor(call, 'session_expired', DISABLED_REASON);

/** The account's kept tokens, opened, or why there are none to use. */
async function keptTokens(
  call: Refresh,
  account: StoredProviderAccount,
): Promise<ProviderTokens | AuthFailure> {
  const tokens = await openTokens(call.cipher, call.userId, account);

  if (tokens === null) return reconnect(call, 'no_tokens');
  if (tokens === 'unreadable') return unreadableTokens(call.r, account.provider, call.userId);

  return tokens;
}

/** The account's kept access token as the answer, or why there is none. */
async function answerWith(call: Refresh, account: StoredProviderAccount): Promise<Answer> {
  const tokens = await keptTokens(call, account);

  return 'ok' in tokens ? tokens : accessAnswer(tokens);
}

/** `answerWith`, once the account's disabled state is read again: a disable since the session check gets no token. */
async function answerIfEnabled(call: Refresh, account: StoredProviderAccount): Promise<Answer> {
  if (await call.r.core.isAccountDisabled(call.userId)) return disabled(call);

  return answerWith(call, account);
}

/** The account's row as it is now, when it is still this user's; null when it is gone or another's. */
async function ownRow(
  call: Refresh,
  account: StoredProviderAccount,
): Promise<StoredProviderAccount | null> {
  const row = await call.r.store.find(account.provider, account.subject);

  return row?.userId === call.userId ? row : null;
}

/**
 * Writes `tokens` over the tokens of `read`, only while the row is still
 * this user's and still holds them: `replaced`, or the row as it is now
 * (null when it is gone or another user's). One atomic step on a store with
 * `replaceTokens`; on one without, the row is read again just before
 * `setTokens`, and a write landing between the two (a sign-in, or a relink of
 * the subject to another user) is overwritten.
 */
async function replaceIfUnchanged(
  call: Refresh,
  read: StoredProviderAccount,
  tokens: StoredProviderTokens,
): Promise<'replaced' | StoredProviderAccount | null> {
  const { store } = call.r;

  if (store.replaceTokens) {
    const replaced = await store.replaceTokens({
      userId: call.userId,
      provider: read.provider,
      subject: read.subject,
      expected: tokensOf(read),
      tokens,
    });

    return replaced ? 'replaced' : ownRow(call, read);
  }

  const row = await ownRow(call, read);

  if (!row || !sameTokens(row, read)) return row;

  await store.setTokens(read.provider, read.subject, tokens);

  return 'replaced';
}

/**
 * Waits while another call holds the account's refresh claim: until it is
 * released, it lapses (`until`, on the auth clock), or gaps adding up to the
 * claim's whole life have passed. The gaps start at `POLL_MS` and double up
 * to `MAX_POLL_MS`.
 */
async function waitForRelease(call: Refresh, until: number): Promise<void> {
  const { r } = call;
  const life = claimMs(r);

  for (
    let waited = 0, gap = POLL_MS;
    waited < life && r.core.clock.now() < until;
    waited += gap, gap = Math.min(gap * 2, MAX_POLL_MS)
  ) {
    await new Promise<void>((resolve) => setTimeout(resolve, gap));

    if (!(await r.core.throttle.providerRefreshHeld(call.key))) return;
  }
}

/** A call that found the claim held: the tokens the other refresh stored, read once it is over. */
async function afterOtherRefresh(
  call: Refresh,
  read: StoredProviderAccount,
  until: number,
): Promise<Answer> {
  await waitForRelease(call, until);

  const row = await ownRow(call, read);

  if (!row) return notLinked(call);

  // The other refresh stored nothing (over the limit, failed, or still
  // running): while the account's limit is spent this call is refused too.
  if (sameTokens(row, read))
    return (
      (await limitSpent(call.r, 'refresh', call.key)) ??
      refusedFor(call, 'oauth_failed', 'concurrent_refresh_failed')
    );

  // A disable while it waited: the holder's own check does not cover this call.
  return answerIfEnabled(call, row);
}

/** The provider said the grant is revoked: the tokens it read go, the link stays. */
async function dropRevokedTokens(call: Refresh, read: StoredProviderAccount): Promise<Answer> {
  const replaced = await replaceIfUnchanged(call, read, NO_TOKENS);

  if (replaced === null) return notLinked(call);
  // Tokens stored meanwhile (a sign-in through the provider) are not the revoked ones.
  if (replaced !== 'replaced') return answerIfEnabled(call, replaced);

  return reconnect(call, 'grant_revoked');
}

/** Sends the refresh to the provider. */
type CallRefresh = (refreshToken: string) => Promise<unknown>;

/** The provider's new tokens, or the failure; a revoked grant is reported as `revoked`. */
async function callProvider(
  call: Refresh,
  send: CallRefresh,
  refreshToken: string,
): Promise<ProviderTokens | 'revoked' | AuthFailure> {
  try {
    const tokens = checkedProviderTokens(await send(refreshToken));

    if (tokens) return tokens;
  } catch (error) {
    if (error instanceof OAuthError && error.reason === GRANT_REVOKED) return 'revoked';

    // As at the callback: a provider's reason only when it reads like one, and the error's class.
    call.r.core.logger.warn('oauth: a provider token refresh failed; the kept tokens stay', {
      provider: call.provider,
      userId: call.userId,
      reason:
        error instanceof OAuthError && REASON_PATTERN.test(error.reason)
          ? error.reason
          : 'refresh_failed',
      error: error instanceof Error ? error.name : typeof error,
    });
  }

  return refusedFor(call, 'oauth_failed', 'refresh_failed');
}

/** The refresh itself, by the call that holds the claim. */
async function refreshUnderClaim(
  call: Refresh,
  send: CallRefresh,
  first: StoredProviderAccount,
  refreshToken: string,
): Promise<Answer> {
  const { r } = call;
  // A refresh that ended between the first read and the claim stored new tokens: use them.
  const read = await ownRow(call, first);

  if (!read) return notLinked(call);
  if (!sameTokens(read, first)) return answerIfEnabled(call, read);

  const limited = await limit(r, 'refresh', call.key, undefined);

  if (limited) return limited;

  const refreshed = await callProvider(call, send, refreshToken);

  if (refreshed === 'revoked') return dropRevokedTokens(call, read);
  if ('ok' in refreshed) return refreshed;

  // A provider that does not rotate the refresh token sends none: the old one stays in use.
  const next: ProviderTokens = {
    ...refreshed,
    refreshToken: refreshed.refreshToken ?? refreshToken,
  };

  const binding = { userId: call.userId, provider: read.provider, subject: read.subject };
  const sealed = await sealTokens(r, binding, next);
  const replaced = await replaceIfUnchanged(call, read, sealed);

  if (replaced === null) return notLinked(call);

  // A disable that landed after the session check gets no token, and what
  // the row holds now (this refresh's tokens, or a sign-in's) is dropped,
  // while it still holds them. A disable after this read drops them itself.
  if (await r.core.isAccountDisabled(call.userId)) {
    await replaceIfUnchanged(
      call,
      replaced === 'replaced' ? { ...read, ...sealed } : replaced,
      NO_TOKENS,
    );

    return disabled(call);
  }

  // Tokens stored meanwhile (a sign-in through the provider) stay, and this
  // call still answers with its own. Only a token this call stored is marked.
  if (replaced === 'replaced' && next.accessTokenExpiresAt === null)
    await r.core.throttle.markProviderTokenFresh(call.key, UNDATED_FRESH_MS);

  return accessAnswer(next);
}

/** The kept access token needs no refresh: more than the skew left, or undated and marked fresh. */
async function stillFresh(call: Refresh, expiresAt: number | null): Promise<boolean> {
  if (expiresAt === null) return call.r.core.throttle.providerTokenFresh(call.key);

  return expiresAt - call.r.core.clock.now() > REFRESH_SKEW_MS;
}

/**
 * A usable access token for the signed-in user's account of `provider`:
 * the kept one while it is fresh, else a new one from the provider, stored
 * first (see the module comment).
 */
export async function refreshProviderTokens<A>(
  r: Runtime,
  input: ProviderTokensInput<A>,
): Promise<Answer> {
  const { cipher } = r.settings;

  if (!cipher)
    throw new AuthConfigError(
      'oauth: refreshProviderTokens needs the plugin to keep tokens (tokens: { cipher })',
    );

  const user = await liveOwner(r, input.session);

  if (!user.ok) return user;

  const userId = user.value;

  // A provider id a database could not hold names no linked account.
  const account = isStorableText(input.provider)
    ? (await r.store.listByUser(userId)).find((held) => held.provider === input.provider)
    : undefined;

  if (!account) return refused(r, 'forbidden', 'not_linked', undefined, userId);

  const call: Refresh = {
    r,
    cipher,
    userId,
    provider: account.provider,
    key: providerAccountKey(r, account.provider, account.subject),
  };

  const kept = await keptTokens(call, account);

  if ('ok' in kept) return kept;

  if (await stillFresh(call, kept.accessTokenExpiresAt)) return accessAnswer(kept);

  if (kept.refreshToken === null) return reconnect(call, 'no_refresh_token');

  const provider = r.settings.providers.get(account.provider);

  if (!provider) return refusedFor(call, 'oauth_failed', 'unknown_provider');

  const refresh = provider.refresh?.bind(provider);

  if (!refresh) return reconnect(call, 'refresh_unsupported');

  const send: CallRefresh = (refreshToken) =>
    refresh({ refreshToken }, providerContext(r, provider));

  const { claimed, until } = await r.core.throttle.claimProviderRefresh(call.key, claimMs(r));

  if (!claimed) return afterOtherRefresh(call, account, until);

  try {
    return await refreshUnderClaim(call, send, account, kept.refreshToken);
  } finally {
    // The refresh's own outcome stands; the claim lapses by itself.
    await r.core.throttle.releaseProviderRefresh(call.key, until).catch((error: unknown) => {
      r.core.logger.error('oauth: a provider refresh claim was not released', {
        provider: account.provider,
        userId,
        error: describeError(error),
      });
    });
  }
}
