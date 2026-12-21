/**
 * A provider's published key set, cached. A token names its key by a `kid`
 * the sender chose, so a fetch per unknown `kid` would let anyone make this
 * server hammer the provider: an unknown one refreshes the set at most once a
 * minute.
 */
import { OAuthError } from './errors';
import type { Jwk } from './jwt';
import type { ProviderContext } from './provider';

/** The key set is fetched again for an unknown `kid` at most this often. */
const KEY_REFRESH_INTERVAL_MS = 60_000;

/** Reads the key set at `jwksUri`; `refresh` asks for a fresh copy, for a `kid` the cached one lacks. */
export type KeySet = (
  context: ProviderContext,
  jwksUri: string,
  refresh: boolean,
) => Promise<readonly Jwk[]>;

/** A key set cached for `ttlMs`, one per provider. */
export function cachedKeySet(ttlMs: number): KeySet {
  let cached: { readonly keys: readonly Jwk[]; readonly fetchedAt: number } | null = null;

  return async (context, jwksUri, refresh) => {
    const now = context.now();
    const maxAge = refresh ? Math.min(KEY_REFRESH_INTERVAL_MS, ttlMs) : ttlMs;

    if (cached !== null && now - cached.fetchedAt < maxAge) return cached.keys;

    const document = await context.http.getJson(jwksUri);
    const found = document['keys'];

    if (!Array.isArray(found)) throw new OAuthError('jwks_malformed');

    const keys = found.filter((key): key is Jwk => typeof key === 'object' && key !== null);

    cached = { keys, fetchedAt: now };

    return keys;
  };
}
