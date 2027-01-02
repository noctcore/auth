/**
 * The document `auth.accounts.exportData` and `exportOwnData` answer: what
 * the auth layer holds about one account, for a data access request. Typed
 * and versioned, with its JSON schema published with the docs
 * (`/auth/schemas/account-export-v1.json`), so an app can merge it into the
 * export of its own data.
 *
 * Secrets are left out by construction: every section is built field by
 * field from the names below, never by copying a stored row, so no password
 * hash, token or token hash, TOTP secret, recovery code hash or session
 * store key can reach it (sessions appear by their public handle). A test
 * walks this type and a real export against a deny list of field names and
 * value shapes (attack A241).
 *
 * Times are ms since the epoch. A plugin section is null when the plugin is
 * not installed; an installed plugin answers its section, empty when it
 * holds nothing for the account.
 *
 * Guide: Build, "Account deletion", "Access requests".
 */

/** What the document is: the value of `format`. */
export const ACCOUNT_EXPORT_FORMAT = 'noctcore-auth-account-export';

/** The version of the document's shape: the value of `version`. */
export const ACCOUNT_EXPORT_VERSION = 1;

/** The fields the user store exposes. */
export interface ExportedProfile {
  /** The account's address; null when the user store holds no live user for the id. */
  readonly email: string | null;
  readonly emailVerified: boolean;
}

/** One live session, by its public handle (never its store key). */
export interface ExportedSession {
  /** The handle `sessions.list` shows for it. */
  readonly handle: string;
  readonly createdAt: number;
  /** When it was last seen. */
  readonly lastActiveAt: number;
  readonly expiresAt: number;
  readonly ip: string;
  readonly userAgent: string;
}

/**
 * The login lockout's state for the account. The lockout keeps no history
 * of past locks: those are the `account.locked` rows of the audit section.
 */
export interface ExportedLock {
  readonly locked: boolean;
  readonly permanent: boolean;
  /** When the temporary lock ends; null when there is none or the lock is permanent. */
  readonly until: number | null;
}

/** A device trusted to skip the login challenge. */
export interface ExportedTrustedDevice {
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** The two-factor plugin's section. */
export interface ExportedTwoFactor {
  /** A confirmed factor guards the account. */
  readonly enrolled: boolean;
  /** `totp` when a factor is stored (confirmed or pending), null otherwise. */
  readonly method: 'totp' | null;
  /** When the stored factor was generated; null without one. */
  readonly createdAt: number | null;
  /** How many recovery codes are left unused. */
  readonly recoveryCodesLeft: number;
  readonly trustedDevices: readonly ExportedTrustedDevice[];
}

/** Whether the app keeps provider tokens for a linked account: metadata only, never a token. */
export interface ExportedProviderTokenState {
  readonly accessTokenKept: boolean;
  readonly refreshTokenKept: boolean;
  /** When the kept access token expires; null when unknown or none is kept. */
  readonly accessTokenExpiresAt: number | null;
}

/** An account at an identity provider linked to this one (the OAuth plugin). */
export interface ExportedProviderAccount {
  readonly provider: string;
  /** The provider's id for the person. */
  readonly subject: string;
  readonly issuer: string | null;
  readonly linkedAt: number;
  readonly tokenState: ExportedProviderTokenState;
}

/** An API key of the account: its public start, name and dates only. */
export interface ExportedApiKey {
  /** The key's public start, `<prefix>_<key id>`, as `apiKeys.list` shows it. */
  readonly prefix: string;
  readonly name: string;
  readonly createdAt: number;
  readonly expiresAt: number | null;
  readonly lastUsedAt: number | null;
}

/** One membership of a scope (the membership plugin). */
export interface ExportedMembership {
  readonly scope: string;
  readonly role: string;
}

/** An invitation the account sent. */
export interface ExportedSentInvitation {
  readonly scope: string;
  /** The address invited. */
  readonly email: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** An invitation to the account's address. */
export interface ExportedReceivedInvitation {
  readonly scope: string;
  /** The user id of who sent it. */
  readonly inviterId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** The invitations plugin's section. */
export interface ExportedInvitations {
  readonly sent: readonly ExportedSentInvitation[];
  readonly received: readonly ExportedReceivedInvitation[];
}

/**
 * One audit row about the account, without its reason or data. `ip` and
 * `userAgent` are the request's, null unless
 * `accounts.export.auditRequestMeta` is `'all'`: a row filed under the user
 * can carry a support agent's or an attacker's.
 */
export interface ExportedAuditEvent {
  readonly type: string;
  readonly at: number;
  readonly ip: string | null;
  readonly userAgent: string | null;
}

/** The audit section, from an audit sink that can read rows back (`AuditSink.forUser`). */
export interface ExportedAudit {
  /** Newest first. */
  readonly events: readonly ExportedAuditEvent[];
  /** False when the account has more rows than one export reads (`ACCOUNT_EXPORT_AUDIT_LIMIT`). */
  readonly complete: boolean;
}

/** The sections a plugin answers through the `accountExport` hook. */
export interface AccountExportSections {
  readonly twoFactor?: ExportedTwoFactor;
  readonly providerAccounts?: readonly ExportedProviderAccount[];
  readonly apiKeys?: readonly ExportedApiKey[];
  readonly memberships?: readonly ExportedMembership[];
  readonly invitations?: ExportedInvitations;
}

/** What the auth layer holds about one account. */
export interface AccountExport {
  readonly format: typeof ACCOUNT_EXPORT_FORMAT;
  readonly version: typeof ACCOUNT_EXPORT_VERSION;
  readonly exportedAt: number;
  readonly userId: string;
  readonly profile: ExportedProfile;
  /** The actions the account must finish (`auth.accounts.requireAction`), sorted. */
  readonly pendingActions: readonly string[];
  /** The live sessions, newest activity first. */
  readonly sessions: readonly ExportedSession[];
  readonly lock: ExportedLock;
  readonly twoFactor: ExportedTwoFactor | null;
  readonly providerAccounts: readonly ExportedProviderAccount[] | null;
  readonly apiKeys: readonly ExportedApiKey[] | null;
  readonly memberships: readonly ExportedMembership[] | null;
  readonly invitations: ExportedInvitations | null;
  /** Null when the audit sink cannot read rows back (it has no `forUser`) or none is configured. */
  readonly audit: ExportedAudit | null;
}
