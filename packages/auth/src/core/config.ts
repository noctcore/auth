/**
 * Everything an app can change, with the default and the reason for it.
 * Where published guidance disagrees on a default, the stricter value wins.
 */
import type { BackgroundOptions } from './background';
import type { HookInput, ScopeDecision } from './hooks';
import type { PluginContext } from './plugin-context';
import type { RandomSource } from '../crypto/random';
import type { SessionCookieConfig } from '../http/cookie';
import type { BreachChecker } from '../password/breach';
import type { PasswordHasher } from '../password/hasher';
import type { PasswordPolicy } from '../password/policy';
import type { AuditSink } from '../ports/audit';
import type { CaptchaVerifier } from '../ports/captcha';
import type { Clock } from '../ports/clock';
import type { Logger, Metrics } from '../ports/logger';
import type { Mailer } from '../ports/mail';
import type { AuthUser, CounterStore, SessionStore, TokenStore, UserStore } from '../ports/stores';
import type { SessionOptions } from '../session/session-types';
import type { Duration } from '../shared/duration';
import type { EmailNormalizer, EmailPolicy } from '../shared/email';
import type { EmailDomainPolicy } from '../shared/email-domains';
import type { DoorRule, LockoutOptions } from '../throttle/rules';

/** Doors with their own rate limit. Keyed by client IP unless noted. */
export type Door =
  | 'login'
  | 'register'
  | 'password-reset-request'
  /** Per user: reset mails one account can receive. */
  | 'password-reset-mail'
  | 'password-reset'
  | 'password-reset-code'
  | 'email-verification'
  /** Per user: verification mails one account can request. */
  | 'email-verification-request'
  /** Asking for a verification mail with no session (`resendEmailVerification`). */
  | 'email-verification-resend'
  /**
   * Per address: verification mails asked for with no session, for one email,
   * known or not, from all IPs. Spent, nothing is mailed and the answer stays
   * the same. Trade-off: anyone who knows an address can spend it; the
   * account's own `email-verification-request` budget is separate.
   */
  | 'email-verification-address'
  /** Per user. */
  | 'password-change'
  /** Per user: re-entering the password for a sensitive action. */
  | 'reauthenticate'
  /**
   * Per address: reset-code guesses for one email, known or not, from all IPs.
   * Trade-off: anyone who knows an address can spend this budget and block
   * that address's code-mode reset for 15 minutes. Link-mode reset (the
   * default) does not use this door and is unaffected.
   */
  | 'password-reset-code-address'
  /** Per user: email change requests one account can make. */
  | 'email-change-request'
  /**
   * Per address: email change requests naming one new address, from every
   * account. Keyed like the lockout, on a hash of the normalised address.
   */
  | 'email-change-address'
  /** Confirming an email change with a code or a link. */
  | 'email-change'
  /** Using a revert link. */
  | 'email-change-revert'
  /** Checking or using the link that cancels a pending account deletion. */
  | 'account-deletion-cancel'
  /**
   * Per user: exports the owner makes of their own account
   * (`accounts.exportOwnData`), spent once every check passed, before the
   * stores are read.
   */
  | 'account-export'
  /**
   * Failed sign-ins from one client IP across every account, over a long
   * window (24 h by default). Only failures spend it: a correct password
   * hands its slot back. When it refuses, login answers exactly as for a
   * wrong password. Everyone behind one shared address shares it: raise
   * `limit`, name the address in `perAddress`, or set `mode: 'log'`.
   */
  | 'login-daily'
  /** Sign-up attempts from one client IP over a long window (24 h by default), taken address or new. */
  | 'register-daily';

export const DEFAULT_DOOR_LIMITS: Readonly<Record<Door, DoorRule>> = {
  login: { limit: 10, window: '1m' },
  register: { limit: 10, window: '1m' },
  'password-reset-request': { limit: 10, window: '1m' },
  'password-reset-mail': { limit: 3, window: '1h' },
  'password-reset': { limit: 10, window: '1m' },
  'password-reset-code': { limit: 10, window: '1m' },
  'email-verification': { limit: 10, window: '1m' },
  'email-verification-request': { limit: 3, window: '1h' },
  'email-verification-resend': { limit: 10, window: '1m' },
  'email-verification-address': { limit: 3, window: '1h' },
  'password-change': { limit: 5, window: '5m' },
  reauthenticate: { limit: 5, window: '5m' },
  'password-reset-code-address': { limit: 5, window: '15m' },
  'email-change-request': { limit: 3, window: '1h' },
  'email-change-address': { limit: 3, window: '1h' },
  'email-change': { limit: 10, window: '1m' },
  'email-change-revert': { limit: 10, window: '1m' },
  'account-deletion-cancel': { limit: 10, window: '1m' },
  'account-export': { limit: 3, window: '1h' },
  'login-daily': { limit: 100, window: '24h' },
  'register-daily': { limit: 50, window: '24h' },
};

/** The doors whose rule takes `perAddress`: the long per-IP budgets, where one shared address can need more. */
export const PER_ADDRESS_DOORS: readonly Door[] = ['login-daily', 'register-daily'];

export interface PasswordResetJob {
  readonly email: string;
  /** Server-minted; safe as a queue job id. Same for repeated requests for one address within a window. */
  readonly dedupeKey: string;
  /** The IP of the request that asked. */
  readonly ip: string;
  /** The user agent of the request that asked, when the framework passed one. Older jobs lack it. */
  readonly userAgent?: string;
}

/**
 * The job `accounts.deletion.schedule` is handed when a user asks to delete
 * their account and a grace period applies: run
 * `auth.jobs.processAccountDeletion(job)` at or after `deleteAt`. Plain data,
 * safe to put on a queue.
 */
export interface AccountDeletionJob {
  readonly userId: string;
  /** When the deletion may run, in ms since the epoch (the date the mail named): delay the job until then. */
  readonly deleteAt: number;
  /** The scope decisions the request passed (`requestDeletion`'s `scopes`), by scope id. */
  readonly scopes?: Readonly<Record<string, ScopeDecision>>;
  /**
   * The id of the request or erasure the job belongs to (random, base64url):
   * it binds the job to it. A job whose request was cancelled (or replaced
   * by a later request, or by support's `accounts.delete`) finds another id
   * on the account and answers `not_pending`, also once a later erasure is
   * under way, whatever the clocks say. A job your app queues to finish an
   * erasure a failed step left carries `AccountStepError.requestId`.
   * Missing or not a non-empty string: the job throws `AuthConfigError`.
   */
  readonly requestId: string;
}

/** A plugin: adds hooks and flows, never endpoints. `Id` becomes the namespace on the auth object. */
export interface AuthPlugin<Id extends string = string, F extends object = object> {
  readonly id: Id;
  // Plugins are written against any app's user and attribute types.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly hooks?: HookInput<any, any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly flows?: (context: PluginContext<any, any>) => F;
  /**
   * The stores the plugin keeps its data in, by option name (`{ store }`).
   * Read only by the production check (`checkProduction`), which reports a
   * store that is missing or marked not for production. Leave out an
   * optional store the plugin was not given: a declared store that is
   * `undefined` is reported as an error.
   */
  readonly stores?: Readonly<Record<string, unknown>>;
  /** Config the plugin cannot work without, checked by `createAuth`. */
  readonly requires?: ReadonlyArray<'captcha'>;
}

export interface AuthConfig<U extends AuthUser, A, P extends readonly AuthPlugin[]> {
  readonly stores: {
    readonly users: UserStore<U>;
    readonly sessions: SessionStore;
    readonly tokens: TokenStore;
    readonly counters: CounterStore;
  };
  readonly password: {
    readonly hasher: PasswordHasher;
    /** Default 12 to 256 characters. */
    readonly policy?: Partial<PasswordPolicy>;
    /** `pwnedPasswords()` recommended. False disables the check. Fails open either way. */
    readonly breachCheck?: BreachChecker | false;
    /**
     * Also check the password at login, once it proved correct, off the
     * response path: a `breached` verdict writes `password.breached_at_login`
     * on every such login, and runs the `onBreachedPassword` hooks and mails
     * the owner (`password-breached`) once a year at most per stored password
     * hash. The sign-in is never refused or slowed by it. Only this check
     * uses the checker's cache. Needs `breachCheck`. Default false.
     */
    readonly breachCheckAtLogin?: boolean;
    /**
     * With `breachCheckAtLogin`: a login whose password is on the list also
     * requires `change-password` of the account (`auth.accounts.requireAction`,
     * audited with actor `breach-check`), in the same check off the response
     * path, on every such login while the action is not pending, and only
     * while the account still holds the password that was checked (the hash
     * the login verified, or another login's rehash of it). That is read just
     * before the write: a password change whose write lands between the read
     * and the write still leaves the action, and the user changes once more.
     * The sign-in that found it goes ahead unrestricted and does not list the
     * action; its session is confined from the first request after the check
     * has written the action, and every later sign-in lists it. Needs a user
     * store with the pending actions. Default false.
     */
    readonly requireChangeOnBreach?: boolean;
  };
  readonly session?: SessionOptions<A> & {
    readonly cookie?: SessionCookieConfig;
    /** How recent a credential proof must be for sensitive actions. Default 10 min. */
    readonly freshAuthAge?: Duration;
    /**
     * Which session management doors ask for a credential proof inside
     * `freshAuthAge`. Both default to true. False skips only the age check:
     * the door still needs a live session of the same user, and every other
     * door (email change, two-factor management) still checks freshness.
     */
    readonly requireFreshAuth?: {
      /** Revoking another device's session with `sessions.revoke`. Default true. */
      readonly revokeSession?: boolean;
      /** Signing out every other device with `sessions.revokeOthers`. Default true. */
      readonly revokeOtherSessions?: boolean;
    };
  };
  /**
   * Server secret, at least 32 bytes. Separate keys are derived from it for
   * code HMACs, trusted-device tokens, session handles and plugins' keyed
   * hashes. Rotating it without `previousSecret` invalidates outstanding
   * codes, device cookies and two-factor recovery codes, never sessions, and
   * changes every session handle (`sessions.list`), so a client holding an
   * old handle must list again. Keep it apart from your CSRF secret.
   */
  readonly secret: Uint8Array | string;
  /**
   * The secret (or secrets, newest first) a rotation replaced, kept for a
   * grace window. Every key is derived from each of them too: a code, device
   * cookie, session handle or keyed hash made under one still verifies, while
   * everything new is signed and stored under `secret` only. Each must be at
   * least 32 bytes and differ from `secret` and from the others. Remove it
   * once the longest-lived value has expired: the trusted-device max age
   * (`throttle.lockout.deviceMaxAge`, 30 days by default), and only after users
   * holding two-factor recovery codes from before the rotation have made a
   * new set, since those never expire. Default none.
   */
  readonly previousSecret?: Uint8Array | string | readonly (Uint8Array | string)[];
  readonly email?: {
    /**
     * How an address is normalised before it is compared, stored or used as a
     * counter key, everywhere. Default `standard` (trim, lowercase A to Z,
     * refuse non-ASCII). `ascii` answers non-ASCII with `email_not_ascii`;
     * `unicode` keeps Unicode addresses (NFC, lowercased, single script per
     * part); or pass your own function, which must be pure and idempotent.
     * Changing it on a live database needs a data migration first: rows
     * normalised under the old policy no longer match.
     */
    readonly normalize?: EmailPolicy | EmailNormalizer;
    /**
     * Which domains may bring an address in, decided on the normalised domain
     * at every door that introduces one: sign-up, an email change request and
     * its confirm, creating and accepting an invitation, and an account
     * created by an OAuth sign-in. `{ allow?, deny? }` lists (`example.com` is
     * that domain only, `*.example.com` its subdomains; `deny` wins), or a
     * function of the domain (lowercase punycode) answering `'allow'` or
     * `'deny'`. Case and IDN spelling never matter. A refused address is
     * answered `email_domain_not_allowed` before anything is looked up.
     * Default: every domain. The disposable-domain list ships separately in
     * `@noctcore/auth/disposable-domains`.
     */
    readonly domainPolicy?: EmailDomainPolicy;
  };
  readonly registration?: {
    /**
     * Answer `email_in_use` for a taken address instead of the uniform answer
     * plus an "account exists" mail. Default false (enumeration safe).
     */
    readonly revealExisting?: boolean;
    /**
     * Issue a session on registration. Only allowed with `revealExisting`, or the session would reveal the account is new.
     * Issuing it is work only a new address does, so it shows in sign-up timing; the answer already says the same.
     */
    readonly autoLogin?: boolean;
  };
  readonly emailVerification?: {
    /**
     * Default `code`: 8 digits, the auth guide's preference, bound to the
     * address it was sent to. `link` mails a link instead. `both` mails one
     * code and one link in the same mail (say a link for a desktop reader and
     * the code for a phone): they are one verification, so spending either
     * ends the other, the code keeps its attempt budget, and a resend or the
     * shared expiry ends both. The code is checked as with `code`, the link
     * as with `link` (`linkWithoutSession` included). Needs `urls.verifyEmail`.
     */
    readonly kind?: 'code' | 'link' | 'both';
    /** Default 15 min for codes and for `both`, 24 h for links. */
    readonly ttl?: Duration;
    readonly digits?: number;
    readonly maxAttempts?: number;
    /**
     * Link verification only (`link` or `both`). Also accept a valid link opened without a
     * session, such as on another device or after the session expired. It
     * verifies the address and signs everyone out, but signs nobody in. A
     * session of another account is still refused. Default false: the link
     * counts only in a signed-in session of the same account.
     *
     * With it on, any request carrying the token verifies, so a mail scanner
     * that fetches the link can verify an account registered on someone
     * else's address. Put the token in the URL fragment and verify only on a
     * POST from a click, never on a GET or on page load.
     */
    readonly linkWithoutSession?: boolean;
  };
  readonly passwordReset?: {
    /** Default `link`. `code` sends digits that are exchanged for a short ticket. */
    readonly kind?: 'link' | 'code';
    /** Default 1 h for links, 15 min for codes. */
    readonly ttl?: Duration;
    readonly digits?: number;
    readonly maxAttempts?: number;
    /** Lifetime of the ticket a verified code becomes. Default 10 min. */
    readonly ticketTtl?: Duration;
    /**
     * Put the request on your queue; your worker calls `auth.jobs.processPasswordReset(job)`.
     * Without it the job runs detached in-process, which keeps the response
     * time independent of the address but is lost if the process dies.
     */
    readonly enqueue?: (job: PasswordResetJob) => Promise<void>;
    /** A completed reset proves the mailbox, so it marks the address verified. Default true. */
    readonly markEmailVerified?: boolean;
  };
  readonly emailChange?: {
    /** Default `code`: 8 digits typed by the signed-in user, bound to the account and the new address. */
    readonly kind?: 'code' | 'link';
    /** Default 15 min for codes, 1 h for links. */
    readonly ttl?: Duration;
    readonly digits?: number;
    readonly maxAttempts?: number;
    /** How long the revert link mailed to the old address works. Default 7 days, the minimum. */
    readonly revertTtl?: Duration;
    /** After a revert, how long the account may not change to the address it lost. Default 30 days. */
    readonly blockAfterRevert?: Duration;
  };
  readonly urls?: {
    /** Required for link verification. Put the token in the fragment with `Referrer-Policy: same-origin` (safe site-wide), or in the path with `Referrer-Policy: no-referrer` on that page only (posting via `fetch`; site-wide `no-referrer` sends `Origin: null` on plain form posts). */
    readonly verifyEmail?: (token: string) => string;
    /** Required for link resets. */
    readonly resetPassword?: (token: string) => string;
    /** Required for link confirmation of an email change. */
    readonly confirmEmailChange?: (token: string) => string;
    /** Required to use the email change flows: the revert link mailed to the old address. */
    readonly revertEmailChange?: (token: string) => string;
    /** Required with `accounts.deletion.gracePeriod`: the link that cancels a deletion the user asked for. */
    readonly cancelAccountDeletion?: (token: string) => string;
  };
  /** Closing accounts (`auth.accounts.disable`). Needs a user store with the disabled state. */
  readonly accounts?: {
    /**
     * Answer `account_disabled` to a sign-in of a disabled account, but only
     * after its password (and second factor, with the two-factor plugin)
     * proved correct, the way `throttle.lockout.revealLocked` answers
     * `account_locked`. Off by default: a disabled account then answers
     * exactly like a wrong password, with the same work and the same
     * lockout counting.
     */
    readonly revealDisabled?: boolean;
    /**
     * Deleting accounts (`auth.accounts.delete`, `requestDeletion`). Needs a
     * user store with the disabled state and `deleteUser`.
     */
    readonly deletion?: {
      /**
       * Off by default: `requestDeletion` erases the account at once. With a
       * period (at least 1 hour) it closes the account at once, mails the
       * account's address a link that cancels the deletion until the period
       * ends, and hands `schedule` a job that finishes the deletion after it.
       * Needs `schedule` and `urls.cancelAccountDeletion`.
       */
      readonly gracePeriod?: Duration;
      /**
       * Puts the deletion job on your queue, delayed until `job.deleteAt`;
       * the worker calls `auth.jobs.processAccountDeletion(job)`. Required
       * with `gracePeriod`. A throw fails the request before anything is
       * written.
       */
      readonly schedule?: (job: AccountDeletionJob) => Promise<void>;
      /**
       * Keep the user row as a tombstone instead of deleting it: the store
       * soft-deletes it with the address replaced by a keyed hash and the
       * password cleared (`UserStore.deleteUser` with `tombstone`). For an
       * app whose own tables point at the user row. Default false: the row
       * is deleted.
       */
      readonly tombstone?: boolean;
    };
    /** Exporting accounts (`auth.accounts.exportData`, `exportOwnData`). */
    readonly export?: {
      /**
       * What the audit section keeps of each row's request: `'none'` (the
       * default) keeps the row's type and time only, `'all'` its IP address
       * and user agent too. Not every row filed under the user is the user's
       * own request: a support agent's (a support export, an admin listing
       * the user's sessions) and an attacker's (a failed sign-in or a
       * sign-up naming the address) carry that caller's address, so with
       * `'all'` the export hands those addresses to the user.
       */
      readonly auditRequestMeta?: 'none' | 'all';
    };
  };
  readonly throttle?: {
    readonly lockout?: LockoutOptions;
    readonly doors?: Partial<Record<Door, DoorRule>>;
    /**
     * The IPv6 network every per-IP counter groups by, in bits: 64 (a /64,
     * the usual allocation of one home line or server) by default, from 32
     * to 128 (128 groups nothing). IPv4 addresses are keyed one by one.
     */
    readonly ipv6Prefix?: number;
  };
  /** Checked on login, register, the reset request and a verification resend without a session. Fails closed. */
  readonly captcha?: CaptchaVerifier;
  readonly mailer: Mailer;
  readonly audit?: AuditSink;
  readonly hooks?: HookInput<U, A>;
  readonly plugins?: P;
  readonly clock?: Clock;
  readonly random?: RandomSource;
  readonly logger?: Logger;
  readonly metrics?: Metrics;
  /**
   * Work the flows run off the response path (every mail, the lock notice, a
   * reset job without `enqueue`). Pass `waitUntil` on runtimes that freeze the
   * instance after the response, a `timeout` and `maxPending` to bound a
   * mailer that hangs. All optional; by default tasks run detached, with no
   * limit. Call `auth.flush()` on shutdown to wait for them.
   */
  readonly background?: BackgroundOptions;
  /**
   * Lets this auth start with `@noctcore/auth/testing` loaded in the process
   * (its memory stores, fakes and the helpers an end-to-end suite signs in
   * with), and lets those helpers use it. Set it only in the config your
   * tests build. Without it `createAuth` refuses to start while the testing
   * entry point is loaded; when `NODE_ENV` is production it refuses the flag
   * and the entry point alike. Default false.
   */
  readonly allowTestHelpers?: boolean;
}
