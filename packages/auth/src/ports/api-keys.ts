/**
 * The contract the API keys plugin (`@noctcore/auth/api-keys`) is handed:
 * machine credentials, each owned by one user, found by a public key id and
 * checked against a SHA-256 of their secret. The secret itself is never
 * handed to the store.
 *
 * The writes that must not race are atomic, and the conformance suite in
 * `@noctcore/auth/testing` (`apiKeyStoreConformance`) checks them:
 *
 * - `revoke` removes a key in one step: of many concurrent revokes exactly
 *   one reports it, and a key once revoked is never found again;
 * - `touchLastUsed` is a compare-and-set: it writes only when the stored
 *   last use is older than the threshold it is given, so of many concurrent
 *   requests at most one writes, and it never recreates a revoked key.
 *
 * Guide: Build, "API keys".
 */

/** An API key as stored. Never the secret: only its hash. */
export interface StoredApiKey {
  /**
   * The public key id: 24 lowercase hex characters (96 random bits), the
   * part of the key between the prefix and the secret. Safe to show, list and
   * log; it is never a credential on its own.
   */
  readonly id: string;
  readonly userId: string;
  /** The owner's label for the key ("CI deploy"). */
  readonly name: string;
  /** SHA-256 of the secret (lowercase hex), under no key. Opaque to the store. */
  readonly hash: string;
  /** The scopes granted at creation, from the app's allowlist. Never widened. */
  readonly scopes: readonly string[];
  /** ms since the epoch. */
  readonly createdAt: number;
  /**
   * ms since the epoch: a key at or past it is refused. Null only for a key
   * created under `allowNonExpiring`.
   */
  readonly expiresAt: number | null;
  /** ms since the epoch of the last accepted use, at most a few minutes stale; null before any. */
  readonly lastUsedAt: number | null;
}

export interface ApiKeyStore {
  /**
   * Stores the key; false (and nothing written) when a key with this id
   * already exists. A unique violation is never thrown.
   */
  create(key: StoredApiKey): Promise<boolean>;
  /** The key with this id (expired or not: the caller checks), or null. */
  find(id: string): Promise<StoredApiKey | null>;
  /** Every key of the user, expired ones included, in no particular order. */
  listByUser(userId: string): Promise<StoredApiKey[]>;
  /**
   * Deletes the key with this id if `userId` owns it; whether this call
   * deleted it. Of many concurrent revokes of one key exactly one gets true.
   */
  revoke(userId: string, id: string): Promise<boolean>;
  /** Deletes every key of the user; the ids this call deleted. */
  revokeAll(userId: string): Promise<string[]>;
  /**
   * Sets `lastUsedAt` to `at` only if the key still exists and its
   * `lastUsedAt` is null or at most `staleBefore`, in one step; whether it
   * wrote. Never creates a key, so a key revoked meanwhile stays revoked, and
   * of many concurrent calls with the same arguments at most one writes.
   */
  touchLastUsed(id: string, at: number, staleBefore: number): Promise<boolean>;
}
