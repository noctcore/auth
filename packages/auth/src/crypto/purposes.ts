/**
 * Every purpose the core and its plugins bind a secret value to, in one place.
 * A purpose names one door: a value made for it is filed, hashed or keyed
 * under that name, so presenting it at any other door finds nothing.
 *
 * - `TOKEN_PURPOSE`: the namespace of a row in the token store (one-time
 *   links, codes and tickets, markers, device login rows). Lookups are bound
 *   to it, so a link minted for one purpose is `unknown` under every other.
 * - `KEYED_HASH_PURPOSE`: the purpose of a `keyedHash` (an HMAC under a key
 *   derived from the plugins root key for that purpose alone).
 * - `ROOT_KEY_PURPOSE`: the keys derived straight from the server secret,
 *   one per use (`crypto/keys.ts`).
 * - `SEALED_PURPOSE`: the purpose a ciphertext names in its context and its
 *   plaintext, so no other ciphertext of the app opens as one.
 * - `RETIRED_PURPOSE`: purposes no longer in use, kept only so none is reused.
 *
 * The values are stored data: a deployed app holds rows filed under them and
 * HMACs keyed by them, so a value never changes (`purpose-derivations.test.ts`
 * pins what they derive). A new purpose gets a new name here, and the purpose
 * matrix in the attack suite fails until it has a row. The core passes no
 * purpose string literal to a token or key helper anywhere else
 * (`tests/lint/purpose-literals.test.ts`).
 *
 * Internal: an app's own plugin picks purposes of its own for
 * `PluginContext.keyedHash` and `tokens`, and should keep clear of these.
 */

/** The token store purposes. */
export const TOKEN_PURPOSE = {
  /** Email verification link or code. */
  emailVerification: 'email-verification',
  /** Password reset link or code. */
  passwordReset: 'password-reset',
  /** The ticket a verified reset code is exchanged for. */
  passwordResetTicket: 'password-reset-ticket',
  /** The code or link that proves a new address. One per user: a new request replaces it. */
  emailChange: 'email-change',
  /** The revert link mailed to the old address. One per user; while it is live the user cannot start another change. */
  emailRevert: 'email-revert',
  /**
   * Not a secret: holds the old address for its owner while the revert link
   * lives. Filed under the owner, found by the address (email-reservation.ts).
   */
  emailReserved: 'email-reserved',
  /** Not a secret: the lockout after a revert that could not restore the address (email-lockout.ts). */
  emailRevertLockout: 'email-revert-lockout',
  /**
   * Not a secret: filed under a revert link (found by the link) when a run
   * failed after moving the address back, so a retry of the link runs every
   * step again (email-change.ts). It holds no data; it expires with the link.
   */
  emailRevertRetry: 'email-revert-retry',
  /** Not a secret: remembers, after a revert, the address the account may not change to for a while. */
  emailChangeBlock: 'email-change-block',
  /** The token of a login challenge: never a session, a reset link or a reset ticket. */
  twoFactorChallenge: 'two-factor-challenge',
  /** An OAuth flow's state. */
  oauthState: 'oauth-state',
  /** An API key creation grant; the key id it pins follows a colon (`apiKeyGrantPurpose`). */
  apiKeyGrant: 'api-key-grant',
  /** A device login's row found by the device code's hash. */
  deviceCode: 'device-code',
  /** A device login's row found by the user code's HMAC. */
  deviceUserCode: 'device-user-code',
  /** A device login's decision, found by the device code's hash. */
  deviceDecision: 'device-decision',
  /** The link that cancels a deletion the user asked for, during its grace period. One per user. */
  accountDeletionCancel: 'account-deletion-cancel',
} as const;

/** The token purpose of the creation grant that pins API key `keyId`. */
export function apiKeyGrantPurpose(keyId: string): string {
  return `${TOKEN_PURPOSE.apiKeyGrant}:${keyId}`;
}

/** The `keyedHash` purposes. */
export const KEYED_HASH_PURPOSE = {
  /**
   * The OAuth plugin's counter keys of one provider account (its callback
   * window, its token refresh claim), so no provider subject is a counter key.
   */
  oauthAccount: 'oauth-account',
  /** A device login's user code as stored: no other secret is hashed under it. */
  deviceUserCode: 'device-user-code',
  /** A recovery code as stored: its HMAC can never double as another plugin's. */
  twoFactorRecoveryCode: 'two-factor-recovery-code',
  /** The keyed hash of a two-factor standing stamp. */
  twoFactorStanding: 'two-factor-standing',
  /** The per-address throttle key of the invitations plugin, so no raw address is a counter key. */
  invitationAddress: 'invitation-address',
  /** What a deleted account's tombstone row holds in place of its address. */
  accountTombstone: 'account-tombstone',
  /** The pseudonym of a deleted account's user id, for the app's audit rows. */
  auditPseudonym: 'audit-pseudonym',
} as const;

/**
 * Purposes that were live once and are retired. Nothing in `src` reads this:
 * it only keeps the strings off the table, so no new purpose reuses one and
 * lets an old stored value verify at a new door. Never reuse a value here.
 */
export const RETIRED_PURPOSE = Object.freeze({
  /**
   * The keyed-hash purpose of invitation tokens before 0.6, read by a fallback
   * lookup since removed. Never reuse it.
   */
  invitationToken: 'invitation',
} as const);

/** The keys derived straight from the server secret, one per use. */
export const ROOT_KEY_PURPOSE = {
  /** The code HMACs of `OneTimeTokens`. */
  codes: 'codes',
  /** Trusted-device cookies. */
  device: 'device',
  /** The root of every `keyedHash` key. */
  plugins: 'plugins',
  /** Public session handles. */
  sessionHandles: 'session-handles',
} as const;

/** The purposes a sealed ciphertext names. */
export const SEALED_PURPOSE = {
  /** A provider's access or refresh token, sealed by the OAuth plugin. */
  oauthToken: 'oauth-token',
} as const;
