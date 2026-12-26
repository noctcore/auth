/**
 * The contract the OAuth plugin (`@noctcore/auth/oauth`) is handed: the
 * accounts at identity providers that sign in to a local user, keyed on the
 * provider and the provider's subject (the OIDC `sub`, or a provider's
 * numeric user id), never on an email address.
 *
 * Every write that must not happen twice is atomic, and the conformance suite
 * in `@noctcore/auth/testing` (`providerAccountStoreConformance`) checks it:
 *
 * - a provider subject belongs to at most one user, and a user holds at most
 *   one account per provider, also under concurrent links;
 * - `unlink` with `requireAnother` removes an account only while the user
 *   keeps another one, in one atomic step, so two unlinks at once can never
 *   leave a passwordless user with no way to sign in;
 * - `unlinkAll` removes every account of a user (account recovery, account
 *   deletion: the rows have no foreign key to your user table);
 * - `replaceTokens`, where the store has it, writes only over the exact
 *   tokens the caller read, on the row of the user it names, in one atomic
 *   step.
 *
 * Guide: Learn, "Account linking"; Build, "Generic OIDC".
 */

/** An account at an identity provider, linked to a local user. */
export interface StoredProviderAccount {
  /** The provider id the plugin was configured with (`google`, `acme-oidc`). */
  readonly provider: string;
  /** The provider's stable id for the person: the OIDC `sub`, or a numeric id as a string. */
  readonly subject: string;
  readonly userId: string;
  /**
   * The issuer the provider was configured with when the account was linked
   * (an OIDC issuer URL), or null for a provider that names none. A sign-in
   * through a provider whose issuer has changed since is refused: the same
   * subject at another issuer is another person.
   */
  readonly issuer: string | null;
  /** ms since the epoch. */
  readonly createdAt: number;
  /**
   * The provider's access token as the app's cipher wrote it, or null. Null
   * unless the app asked the plugin to keep tokens; never the token itself.
   */
  readonly accessToken: string | null;
  /** The refresh token as the app's cipher wrote it, or null. */
  readonly refreshToken: string | null;
  /** When the access token expires, in ms since the epoch, or null when unknown. */
  readonly accessTokenExpiresAt: number | null;
}

/** The encrypted tokens of an account, as `setTokens` writes them. */
export type StoredProviderTokens = Pick<
  StoredProviderAccount,
  'accessToken' | 'refreshToken' | 'accessTokenExpiresAt'
>;

/** What `unlink` did. `last`: refused, the user would keep no other account. */
export type UnlinkResult = 'unlinked' | 'missing' | 'last';

export interface ProviderAccountStore {
  /** The account with this provider and subject, or null. */
  find(provider: string, subject: string): Promise<StoredProviderAccount | null>;
  /** The user's accounts, in no particular order. */
  listByUser(userId: string): Promise<StoredProviderAccount[]>;
  /**
   * Stores the account. False, and nothing written, when the provider and
   * subject are linked already (to anyone) or the user already holds an
   * account of this provider. Of many concurrent links of one subject, or of
   * one user and provider, at most one gets true. A unique violation is never
   * thrown.
   */
  link(account: StoredProviderAccount): Promise<boolean>;
  /**
   * Removes the user's account of `provider`. With `requireAnother`, only
   * while the user holds at least one other account, decided and written in
   * one atomic step: of two concurrent unlinks of a user's last two accounts,
   * one answers `last`. `missing` when the user holds no account of it, or,
   * with `subject`, when the account the user holds has another subject
   * (nothing is removed then).
   */
  unlink(input: {
    readonly userId: string;
    readonly provider: string;
    readonly requireAnother: boolean;
    /** Remove the account only when it is this subject's. */
    readonly subject?: string;
  }): Promise<UnlinkResult>;
  /**
   * Removes every account of the user and returns the provider ids it
   * removed. For account recovery, and when you delete the user.
   */
  unlinkAll(userId: string): Promise<string[]>;
  /** Replaces the stored tokens of the account; does nothing when it is gone. */
  setTokens(provider: string, subject: string, tokens: StoredProviderTokens): Promise<void>;
  /**
   * Replaces the account's tokens with `tokens` only while its row is still
   * `userId`'s and still holds exactly `expected` (both ciphertexts and the
   * expiry), decided and written in one atomic step. True when it wrote;
   * false, and nothing written, otherwise (the row gone, another user's, or
   * holding other tokens).
   *
   * Optional. `refreshProviderTokens` uses it to store refreshed tokens, and
   * to drop revoked ones, without overwriting a sign-in that stored tokens
   * meanwhile. Without it the refresh reads the row again and then calls
   * `setTokens`, which is keyed on the provider and the subject only, so a
   * write that lands between that read and the write is overwritten, a
   * relink of the subject to another user included.
   */
  replaceTokens?(input: ReplaceTokensInput): Promise<boolean>;
}

/** What `replaceTokens` is handed. */
export interface ReplaceTokensInput {
  readonly userId: string;
  readonly provider: string;
  readonly subject: string;
  /** The tokens the row must still hold, as they were read. */
  readonly expected: StoredProviderTokens;
  /** The tokens written in their place. */
  readonly tokens: StoredProviderTokens;
}
