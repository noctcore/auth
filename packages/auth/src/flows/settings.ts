/** The resolved, validated settings the flows read. Built once by `createAuth`. */
import type { PasswordResetJob } from '../core/config';
import type { AuthUser, WithPasswordHash } from '../ports/stores';

export const PURPOSE = {
  emailVerification: 'email-verification',
  passwordReset: 'password-reset',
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
} as const;

export const RESET_PURPOSES: readonly string[] = [
  PURPOSE.passwordReset,
  PURPOSE.passwordResetTicket,
];

/**
 * The data every reset link, code and ticket is stored with: the address it
 * was mailed to. A reset applies only while the account still names that
 * address (`resetAddressRefusal`), so a link mailed to an address the account
 * has since left (an email change, a revert) cannot set its password.
 */
export function resetAddress(user: AuthUser): Record<string, string> {
  return { email: user.email };
}

/**
 * Why a reset token may not be applied to the account as it is now, or null
 * when it may: `address_changed` when it was mailed to another address,
 * `address_missing` when it names none (one issued before reset tokens named
 * their address). A token without an address is refused rather than trusted:
 * nothing shows where it was mailed, and it lives an hour at most by default,
 * so the user asks again.
 */
export function resetAddressRefusal(
  data: Readonly<Record<string, string>>,
  user: AuthUser,
): 'address_changed' | 'address_missing' | null {
  const mailedTo = data['email'];

  if (mailedTo === undefined) return 'address_missing';

  return mailedTo === user.email ? null : 'address_changed';
}

/** What a password change or reset voids: resets, and an email change started under the old password. */
export const PASSWORD_PURPOSES: readonly string[] = [...RESET_PURPOSES, PURPOSE.emailChange];

export interface FlowSettings {
  readonly revealExisting: boolean;
  readonly autoLogin: boolean;
  readonly verification: {
    readonly kind: 'code' | 'link';
    readonly ttlMs: number;
    readonly digits: number;
    readonly maxAttempts: number;
    readonly linkWithoutSession: boolean;
  };
  readonly reset: {
    readonly kind: 'link' | 'code';
    readonly ttlMs: number;
    readonly digits: number;
    readonly maxAttempts: number;
    readonly ticketTtlMs: number;
    readonly markEmailVerified: boolean;
    readonly enqueue: ((job: PasswordResetJob) => Promise<void>) | undefined;
  };
  readonly emailChange: {
    readonly kind: 'code' | 'link';
    readonly ttlMs: number;
    readonly digits: number;
    readonly maxAttempts: number;
    readonly revertTtlMs: number;
    readonly blockAfterRevertMs: number;
  };
  readonly urls: {
    readonly verifyEmail: ((token: string) => string) | undefined;
    readonly resetPassword: ((token: string) => string) | undefined;
    readonly confirmEmailChange: ((token: string) => string) | undefined;
    readonly revertEmailChange: ((token: string) => string) | undefined;
  };
  readonly freshAuthAgeMs: number;
  /** Which session management doors check `freshAuthAgeMs`. */
  readonly requireFreshAuth: {
    readonly revokeSession: boolean;
    readonly revokeOtherSessions: boolean;
  };
}

/**
 * The user without the `passwordHash` field: what hooks and callers are
 * given. The same fields a spread copies, each read once on the credential
 * itself, so a getter that reads a hidden field or a private one still
 * answers as it does on the store's object, and its answer is pinned as
 * data. That includes an own getter the app wrote that derives a value from
 * the hash: it answers with its real value. Only the `passwordHash` field is left out; what
 * else the app's store object exposes about the hash is the app's to decide,
 * since the core cannot tell such a field from any other. A getter that
 * throws is carried over as one that throws the same error, so the frozen
 * view the hooks get refuses the user (`user_not_readable`) instead of the
 * flow throwing here.
 */
export function publicUser<U extends AuthUser>(credential: WithPasswordHash<U>): U {
  const user = {};

  for (const key of Reflect.ownKeys(credential)) {
    const field = Object.getOwnPropertyDescriptor(credential, key);

    if (key === 'passwordHash' || !field?.enumerable) continue;

    Object.defineProperty(user, key, { ...readOnce(credential, key), enumerable: true });
  }

  return user as U;
}

/** A field of `source` read once: its value as writable data, or a getter that throws what reading it threw. */
function readOnce(source: object, key: PropertyKey): PropertyDescriptor {
  try {
    return { value: Reflect.get(source, key) as unknown, writable: true, configurable: true };
  } catch (error) {
    return {
      get() {
        throw error;
      },
      configurable: true,
    };
  }
}
