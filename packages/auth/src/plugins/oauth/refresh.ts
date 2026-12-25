/**
 * A fresh access token for the signed-in user's linked provider account,
 * refreshed with the kept refresh token when the stored one is stale.
 *
 * - The account is the session user's own: the session is read through
 *   `requireActingSession` (live, still the same user's, an account the app
 *   has not disabled), and the account is looked up among that user's links
 *   only. A ciphertext from another account does not open (sealed-tokens.ts).
 * - A kept access token with more than `REFRESH_SKEW_MS` left is returned as
 *   it is; one that expires sooner, or whose expiry the provider did not
 *   give, is refreshed.
 * - One refresh per account at a time, across every process on the same
 *   counter store: a refresh first claims the account there (an atomic
 *   increment). A call that finds the claim held makes no provider call: it
 *   waits until the claim is released or lapses, then answers with the
 *   tokens the refresh stored. The claim lapses after twice the HTTP timeout
 *   plus `CLAIM_MARGIN_MS`, so a process that dies holding it blocks nobody
 *   for longer.
 * - The new tokens are stored before the access token is returned. A
 *   provider that sends no new refresh token keeps the old one in use.
 * - A provider that says the grant is revoked (`invalid_grant`): the kept
 *   tokens are dropped, the link stays, and the answer is
 *   `oauth_reconnect_required` until a sign-in through the provider stores
 *   new ones. Any other failure (an outage, a timeout, a
 *   malformed answer) leaves the kept tokens as they were and answers
 *   `oauth_failed`.
 * - New tokens are written, and revoked ones dropped, only while the row
 *   still holds the tokens the refresh read, re-read just before: tokens a
 *   sign-in stored meanwhile are kept and answered with. The one other write
 *   drops the tokens of an account disabled while the refresh ran.
 * - No token reaches an audit row, a log line or an error.
 */
import { GRANT_REVOKED } from './token';
import { OAuthError, REASON_PATTERN } from './errors';
import { liveOwner, unreadableTokens, type ProviderTokensInput } from './linking';
import { checkedProviderTokens, type ProviderTokens } from './provider';
import { providerAccountKey, providerContext, refused, type Runtime } from './runtime';
import { NO_TOKENS, openTokens, sealTokens } from './sealed-tokens';
import { DISABLED_REASON } from '../../core/hooks';
import { secretsEqual } from '../../crypto/hash';
import type { StoredProviderAccount } from '../../ports/provider-accounts';
import type { SecretCipher } from '../../ports/two-factor';
import { describeError } from '../../shared/describe-error';
import { AuthConfigError, ok, type AuthFailure, type AuthResult } from '../../shared/errors';
import { isStorableText } from '../../shared/text';

/** An access token a provider issued for the signed-in user's linked account. */
export interface ProviderAccessToken {
  readonly accessToken: string;
  /** ms since the epoch, or null when the provider did not say. */
  readonly accessTokenExpiresAt: number | null;
}

/** A kept access token that expires within this is refreshed: a minute. */
export const REFRESH_SKEW_MS = 60_000;

/** The HTTP requests one refresh may send, each within the timeout: discovery, then the token endpoint. */
const REFRESH_REQUESTS = 2;

/** What a refresh claim lasts beyond those requests. */
const CLAIM_MARGIN_MS = 10_000;

/** How often a call waiting for another refresh of the account looks again. */
const POLL_MS = 100;

type Answer = AuthResult<ProviderAccessToken>;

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
function sameTokens(a: StoredProviderAccount, b: StoredProviderAccount): boolean {
  return (
    sameCiphertext(a.accessToken, b.accessToken) &&
    sameCiphertext(a.refreshToken, b.refreshToken) &&
    a.accessTokenExpiresAt === b.accessTokenExpiresAt
  );
}

const notLinked = (r: Runtime, userId: string) =>
  refused(r, 'forbidden', 'not_linked', undefined, userId);

const reconnect = (r: Runtime, userId: string, reason: string) =>
  refused(r, 'oauth_reconnect_required', reason, undefined, userId);

/** The account's kept tokens, opened, or why there are none to use. */
async function keptTokens(
  r: Runtime,
  cipher: SecretCipher,
  userId: string,
  account: StoredProviderAccount,
): Promise<ProviderTokens | AuthFailure> {
  const tokens = await openTokens(cipher, userId, account);

  if (tokens === null) return reconnect(r, userId, 'no_tokens');
  if (tokens === 'unreadable') return unreadableTokens(r, account.provider, userId);

  return tokens;
}

/** The account's kept access token as the answer, or why there is none. */
async function answerWith(
  r: Runtime,
  cipher: SecretCipher,
  userId: string,
  account: StoredProviderAccount,
): Promise<Answer> {
  const tokens = await keptTokens(r, cipher, userId, account);

  if ('ok' in tokens) return tokens;

  return ok({ accessToken: tokens.accessToken, accessTokenExpiresAt: tokens.accessTokenExpiresAt });
}

/** The account's row as it is now, when it is still this user's; null when it is gone or another's. */
async function ownRow(
  r: Runtime,
  userId: string,
  account: StoredProviderAccount,
): Promise<StoredProviderAccount | null> {
  const row = await r.store.find(account.provider, account.subject);

  return row?.userId === userId ? row : null;
}

/**
 * Waits while another call holds the account's refresh claim: until it is
 * released, it lapses (`until`, on the auth clock), or as many looks as the
 * claim's whole life allows have passed.
 */
async function waitForRelease(r: Runtime, key: string, until: number): Promise<void> {
  const looks = Math.ceil(claimMs(r) / POLL_MS);

  for (let look = 0; look < looks && r.core.clock.now() < until; look++) {
    await new Promise<void>((resolve) => setTimeout(resolve, POLL_MS));

    if (!(await r.core.throttle.providerRefreshHeld(key))) return;
  }
}

/** A call that found the claim held: the tokens the other refresh stored, read once it is over. */
async function afterOtherRefresh(
  r: Runtime,
  cipher: SecretCipher,
  userId: string,
  read: StoredProviderAccount,
  claim: { readonly key: string; readonly until: number },
): Promise<Answer> {
  await waitForRelease(r, claim.key, claim.until);

  const row = await ownRow(r, userId, read);

  if (!row) return notLinked(r, userId);

  // The other refresh stored nothing: it failed (its own call has the reason) or still runs.
  if (sameTokens(row, read))
    return refused(r, 'oauth_failed', 'concurrent_refresh_failed', undefined, userId);

  return answerWith(r, cipher, userId, row);
}

/** The provider said the grant is revoked: the tokens it read go, the link stays. */
async function dropRevokedTokens(
  r: Runtime,
  cipher: SecretCipher,
  userId: string,
  read: StoredProviderAccount,
): Promise<Answer> {
  const row = await ownRow(r, userId, read);

  if (!row) return notLinked(r, userId);
  // Tokens stored meanwhile (a sign-in through the provider) are not the revoked ones.
  if (!sameTokens(row, read)) return answerWith(r, cipher, userId, row);

  await r.store.setTokens(read.provider, read.subject, NO_TOKENS);

  return reconnect(r, userId, 'grant_revoked');
}

/** Sends the refresh to the provider. */
type CallRefresh = (refreshToken: string) => Promise<unknown>;

/** The provider's new tokens, or the failure; a revoked grant is reported as `revoked`. */
async function callProvider(
  r: Runtime,
  call: CallRefresh,
  account: StoredProviderAccount,
  refreshToken: string,
): Promise<ProviderTokens | 'revoked' | AuthFailure> {
  try {
    const tokens = checkedProviderTokens(await call(refreshToken));

    if (tokens) return tokens;
  } catch (error) {
    if (error instanceof OAuthError && error.reason === GRANT_REVOKED) return 'revoked';

    // As at the callback: a provider's reason only when it reads like one, and the error's class.
    r.core.logger.warn('oauth: a provider token refresh failed; the kept tokens stay', {
      provider: account.provider,
      userId: account.userId,
      reason:
        error instanceof OAuthError && REASON_PATTERN.test(error.reason)
          ? error.reason
          : 'refresh_failed',
      error: error instanceof Error ? error.name : typeof error,
    });
  }

  return refused(r, 'oauth_failed', 'refresh_failed', undefined, account.userId);
}

/** The refresh itself, by the call that holds the claim. */
async function refreshHeld(
  r: Runtime,
  cipher: SecretCipher,
  call: CallRefresh,
  userId: string,
  first: StoredProviderAccount,
  refreshToken: string,
): Promise<Answer> {
  // A refresh that ended between the first read and the claim stored new tokens: use them.
  const read = await ownRow(r, userId, first);

  if (!read) return notLinked(r, userId);
  if (!sameTokens(read, first)) return answerWith(r, cipher, userId, read);

  const called = await callProvider(r, call, read, refreshToken);

  if (called === 'revoked') return dropRevokedTokens(r, cipher, userId, read);
  if ('ok' in called) return called;

  // A provider that does not rotate the refresh token sends none: the old one stays in use.
  const next: ProviderTokens = { ...called, refreshToken: called.refreshToken ?? refreshToken };
  const binding = { userId, provider: read.provider, subject: read.subject };
  // Sealed before the re-read, so the read and the write stay close together.
  const sealed = await sealTokens(r, binding, next);
  const row = await ownRow(r, userId, read);

  if (!row) return notLinked(r, userId);

  // Tokens stored meanwhile (a sign-in through the provider) stay; this call still has its own.
  if (sameTokens(row, read)) await r.store.setTokens(read.provider, read.subject, sealed);

  // A disable that landed after the session check gets no token, and may
  // have dropped the kept ones before the write above: read the state again
  // and drop them. A disable after this read drops them itself.
  if (await r.core.isAccountDisabled(userId)) {
    await r.store.setTokens(read.provider, read.subject, NO_TOKENS);

    return refused(r, 'session_expired', DISABLED_REASON, undefined, userId);
  }

  return ok({ accessToken: next.accessToken, accessTokenExpiresAt: next.accessTokenExpiresAt });
}

/**
 * A usable access token for the signed-in user's account of `provider`:
 * the kept one while it has more than `REFRESH_SKEW_MS` left, else a new one
 * from the provider, stored first (see the module comment).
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
  if (!isStorableText(input.provider)) return notLinked(r, userId);

  const account = (await r.store.listByUser(userId)).find(
    (held) => held.provider === input.provider,
  );

  if (!account) return notLinked(r, userId);

  const kept = await keptTokens(r, cipher, userId, account);

  if ('ok' in kept) return kept;

  const expiresAt = kept.accessTokenExpiresAt;

  if (expiresAt !== null && expiresAt - r.core.clock.now() > REFRESH_SKEW_MS)
    return ok({ accessToken: kept.accessToken, accessTokenExpiresAt: expiresAt });

  if (kept.refreshToken === null) return reconnect(r, userId, 'no_refresh_token');

  const provider = r.settings.providers.get(account.provider);

  if (!provider) return refused(r, 'oauth_failed', 'unknown_provider', undefined, userId);

  const refresh = provider.refresh?.bind(provider);

  if (!refresh) return reconnect(r, userId, 'refresh_unsupported');

  const call: CallRefresh = (refreshToken) =>
    refresh({ refreshToken }, providerContext(r, provider));

  const key = providerAccountKey(r, account.provider, account.subject);
  const { claimed, until } = await r.core.throttle.claimProviderRefresh(key, claimMs(r));

  if (!claimed) return afterOtherRefresh(r, cipher, userId, account, { key, until });

  try {
    return await refreshHeld(r, cipher, call, userId, account, kept.refreshToken);
  } finally {
    // The refresh's own outcome stands; the claim lapses by itself.
    await r.core.throttle.releaseProviderRefresh(key, until).catch((error: unknown) => {
      r.core.logger.error('oauth: a provider refresh claim was not released', {
        provider: account.provider,
        userId,
        error: describeError(error),
      });
    });
  }
}
