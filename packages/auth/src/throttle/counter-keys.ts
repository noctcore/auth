/**
 * The counter-store keys the throttle reads and writes, in one place so the
 * key scheme can be read (and audited) at a glance. Every account key is
 * derived from the normalised email, never the user id, so a known and an
 * unknown address do identical work.
 */
import { sha256Hex } from '../crypto/hash';

/** Store key for an account derived from its normalised email. */
export function accountKey(normalizedEmail: string): string {
  return sha256Hex(`account:${normalizedEmail}`);
}

export const counterKeys = {
  /** A fixed-window rate limit for one door and caller (a per-IP caller is `Throttle.ipKey` of the address). */
  rateLimit: (scope: string) => `rl:${scope}`,
  /** Present once a rate limit's window has written its one audit row; lapses with the window. */
  rateLimitNotice: (scope: string) => `rln:${scope}`,
  /** Present while the account is locked; its TTL is the lock. */
  lock: (account: string) => `lock:${account}`,
  /** Attempts from one IP against one account; `ip` is the per-IP key (`Throttle.ipKey`), never the raw address. */
  accountIp: (account: string, ip: string) => `aip:${account}:${ip}`,
  /** Attempts against one account from every source. */
  account: (account: string) => `acct:${account}`,
  /** Present while an address with no account is in the permanent tier; only an admin or a sign-up clears it. */
  permanent: (account: string) => `perm:${account}`,
  /**
   * Present while an account is in the permanent tier, keyed on its user id
   * so the lock follows the account through an email change.
   */
  permanentUser: (userId: string) => `permu:${sha256Hex(`user:${userId}`)}`,
  /** Locks in a row toward the permanent tier (password and second-factor locks); a completed sign-in resets it. */
  escalation: (account: string) => `esc:${account}`,
  /**
   * Account-wide slots that correct passwords reserved and may have back
   * (`countSuccesses: false`); cleared when a new account-wide window opens.
   */
  owed: (account: string) => `owed:${account}`,
  /** Refunds claimed against `owed`, so parallel completions never take back more than it holds. */
  refunded: (account: string) => `refd:${account}`,
  /** The backoff tier: how many locks in a row, renewed on each one. */
  tier: (account: string) => `tier:${account}`,
  /** One trusted device's attempts under a lock. */
  device: (account: string, deviceId: string) => `dev:${account}:${deviceId}`,
  /** The budget shared by all of an account's trusted devices under a lock. */
  devices: (account: string) => `devs:${account}`,
  /**
   * Present while a login is replacing a user's imported recovery code set:
   * only the first caller in its window rotates. Hashed, so the counter
   * store never holds a user id.
   */
  recoveryCodeRotation: (userId: string) => `rot:${sha256Hex(`rotation:${userId}`)}`,
  /**
   * Present once the owner was mailed that this stored password hash is on
   * the breach list. Hashed, so the counter store holds neither the user id
   * nor the password hash, and never anything of the breach lookup.
   */
  breachNotice: (userId: string, passwordHash: string | null) =>
    `bpn:${sha256Hex(`breach-notice:${userId}:${passwordHash}`)}`,
  /**
   * Present while a session support ended by handle (`auth.admin.sessions.revoke`)
   * could still be re-issued by a request that read it before: a re-issue
   * of it that mints is rolled back. Hashed, so the counter store never holds
   * a session's store key.
   */
  endedSession: (sessionId: string) => `ends:${sha256Hex(`ended-session:${sessionId}`)}`,
  /**
   * Present while a confirm of this user's email change runs: the next one
   * waits its turn. Hashed, so the counter store never holds a user id.
   */
  emailChange: (userId: string) => `emc:${sha256Hex(`email-change:${userId}`)}`,
  /**
   * Present while one refresh of a linked provider account's tokens runs:
   * every other refresh of that account waits for it. `account` is the OAuth
   * plugin's keyed hash of the provider and subject, so no subject is a key.
   */
  providerRefresh: (account: string) => `oref:${account}`,
  /**
   * Present for a while after a refresh stored an access token whose expiry
   * the provider did not give: the token counts as fresh until it lapses.
   * `account` is the same keyed hash.
   */
  providerTokenFresh: (account: string) => `ofresh:${account}`,
  /** The scope of a second factor's lock, tier and attempts: never an account's own keys. */
  factor: (account: string) => `2fa:${account}`,
} as const;
