import type { ProviderAccountStore } from '@noctcore/auth';

/** A sign-in method of the old system: one person's account at an identity provider. */
export interface ExportedProviderAccount {
  /** The new user id from the user import. */
  readonly userId: string;
  /** The provider id you configure in the OAuth plugin (`google`, `acme-oidc`). */
  readonly provider: string;
  /** The provider's stable id for the person: the OIDC `sub`, or a numeric id as a string. */
  readonly subject: string;
  /** When the old system linked it, in milliseconds since the epoch. */
  readonly linkedAt: number;
}

/**
 * Links one provider account to its user. `issuer` must be exactly what the
 * provider is configured with (the `issuer` property of the provider object
 * given to `oauth()`), or null for a provider that has none: a stored row with another issuer is refused at
 * sign-in. Tokens are left empty; the plugin writes them at the next sign-in
 * when it is given a cipher. False when the subject is linked already or the
 * user already holds an account at this provider.
 */
export function importProviderAccount(
  accounts: ProviderAccountStore,
  issuer: string | null,
  row: ExportedProviderAccount,
): Promise<boolean> {
  return accounts.link({
    provider: row.provider,
    subject: row.subject,
    userId: row.userId,
    issuer,
    createdAt: row.linkedAt,
    accessToken: null,
    refreshToken: null,
    accessTokenExpiresAt: null,
  });
}
