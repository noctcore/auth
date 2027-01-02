/**
 * The rows of the configuration reference (reference/configuration.mdx), one
 * array per table. Every cell is one line of inline Markdown: `code`,
 * [links](/auth/...) and **bold** are rendered, nothing else. Longer
 * explanations belong under the table on the page, not here.
 *
 * `default` is what the package uses when the key is left out. Every default
 * and every digit in these rows is checked against the package source by
 * site/scripts/reference-config.test.ts, so a changed default fails there.
 *
 * Each row gets the anchor `<prefix->key`, lowercased, with every run of
 * other characters turned into one hyphen: `session.cookie.sameSite` is
 * `#session-cookie-samesite`. Renaming a key renames its anchor.
 */
export interface ConfigRow {
  /** The key as an app writes it, or the option, door or field name. */
  readonly key: string;
  /** The type, short. Left out where the table says it once (the doors). */
  readonly type?: string;
  /** The value used when the key is left out, as inline Markdown. */
  readonly default: string;
  /** One line: what it does, or for the doors, what the limit is keyed by. */
  readonly does: string;
  /** In a summary table (`link`), where the key links to, when not its own row. */
  readonly anchor?: string;
}

/** The anchor of a row: `session.cookie.sameSite` is `session-cookie-samesite`. */
export function rowId(key: string, prefix?: string): string {
  return `${prefix ? `${prefix}-` : ''}${key}`
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-|-$/gu, '');
}

/** The keys a typical app sets; each links to its full row. */
export const essentials: readonly ConfigRow[] = [
  {
    key: 'stores',
    type: 'object',
    default: 'required',
    anchor: 'required',
    does: 'Users and tokens from `@noctcore/auth-prisma`, sessions and counters from `@noctcore/auth-redis` (or, without Redis, from `@noctcore/auth-prisma` on PostgreSQL).',
  },
  {
    key: 'password.hasher',
    type: 'PasswordHasher',
    default: 'required',
    does: '`argon2id()` from `@noctcore/auth/argon2`.',
  },
  {
    key: 'secret',
    type: 'string | Uint8Array',
    default: 'required',
    does: 'The server secret, at least 32 bytes, kept apart from your CSRF secret.',
  },
  {
    key: 'mailer',
    type: 'Mailer',
    default: 'required',
    does: 'Enqueues each mail; flows never await it.',
  },
  {
    key: 'urls.resetPassword',
    type: '(token) => string',
    default: 'none',
    does: 'Required for link resets, which are the default.',
  },
  {
    key: 'password.breachCheck',
    type: 'BreachChecker | false',
    default: 'none',
    does: 'Pass `pwnedPasswords()` to refuse passwords from known breaches.',
  },
  {
    key: 'session.cookie.secure',
    type: 'boolean',
    default: '`true`',
    does: 'Set `false` only for plain-HTTP local development.',
  },
];

export const required: readonly ConfigRow[] = [
  {
    key: 'stores.users',
    type: 'UserStore',
    default: 'required',
    does: 'Users and their password hashes. `@noctcore/auth-prisma` ships one.',
  },
  {
    key: 'stores.tokens',
    type: 'TokenStore',
    default: 'required',
    does: 'One-time codes and links, stored only as hashes. `@noctcore/auth-prisma` ships one.',
  },
  {
    key: 'stores.sessions',
    type: 'SessionStore',
    default: 'required',
    does: 'Sessions. `@noctcore/auth-redis` ships one, and `@noctcore/auth-prisma` one on PostgreSQL.',
  },
  {
    key: 'stores.counters',
    type: 'CounterStore',
    default: 'required',
    does: 'Rate limits and lockout. `@noctcore/auth-redis` ships one, and `@noctcore/auth-prisma` one on PostgreSQL.',
  },
  {
    key: 'password.hasher',
    type: 'PasswordHasher',
    default: 'required',
    does: 'Use `argon2id()` from `@noctcore/auth/argon2`.',
  },
  {
    key: 'secret',
    type: 'string | Uint8Array',
    default: 'required',
    does: 'The server secret, at least 32 bytes. See [what rotating it does](#what-rotating-the-secret-does).',
  },
  {
    key: 'mailer',
    type: 'Mailer',
    default: 'required',
    does: '`send(event)` enqueues the mail. See [Mail into your templates and queue](/auth/build/mail/).',
  },
];

export const rotation: readonly ConfigRow[] = [
  {
    key: 'previousSecret',
    type: 'string | Uint8Array | a list of them',
    default: 'none',
    does: 'The secret, or secrets newest first, that a rotation replaced, kept for a grace window. Each at least 32 bytes, and different from `secret` and from each other. An empty string is refused, not read as unset.',
  },
];

export const password: readonly ConfigRow[] = [
  {
    key: 'password.policy.minLength',
    type: 'number',
    default: '`12`',
    does: 'The shortest password accepted. A configured minimum below 8 is refused.',
  },
  {
    key: 'password.policy.maxLength',
    type: 'number',
    default: '`256`',
    does: 'Bounds the hashing work one request can make the server do.',
  },
  {
    key: 'password.breachCheck',
    type: 'BreachChecker | false',
    default: 'none',
    does: 'Pass `pwnedPasswords()` to refuse passwords from known breaches (recommended). Fails open.',
  },
  {
    key: 'password.breachCheckAtLogin',
    type: 'boolean',
    default: '`false`',
    does: "Also check a password that proved correct at login, off the response path: a breached one still signs in and writes `password.breached_at_login`; the first such login per stored password hash in a year runs the `onBreachedPassword` hooks and mails the owner. The only check that uses the checker's cache. Needs `breachCheck`.",
  },
  {
    key: 'password.requireChangeOnBreach',
    type: 'boolean',
    default: '`false`',
    does: 'When the check at login finds the password breached, also require `change-password` on the account (actor `breach-check`), unless the password changed while the check ran. From the first request after the check has written it, the sessions of the account reach only the routes marked for it until the password changes. Needs `breachCheckAtLogin` and a user store with the pending actions: see [Required actions](/auth/build/required-actions/).',
  },
];

export const pwnedPasswordsOptions: readonly ConfigRow[] = [
  {
    key: 'timeoutMs',
    type: 'number',
    default: '`3000`',
    does: 'How long to wait for the range API, in milliseconds.',
  },
  {
    key: 'fetch',
    type: 'typeof fetch',
    default: 'global `fetch`',
    does: 'The fetch to call it with.',
  },
  {
    key: 'userAgent',
    type: 'string',
    default: "`'noctcore-auth'`",
    does: 'The `User-Agent` header sent.',
  },
  {
    key: 'baseUrl',
    type: 'string',
    default: "`'https://api.pwnedpasswords.com/range/'`",
    does: 'The public range API.',
  },
  {
    key: 'onResult',
    type: '(outcome) => void',
    default: 'none',
    does: 'Called with every outcome, to log or count it. Not awaited.',
  },
  {
    key: 'logger',
    type: 'Logger',
    default: 'silent',
    does: 'Where a throw from `onResult` is reported.',
  },
  {
    key: 'cache',
    type: '{ ttlMs?, maxEntries? } | false',
    default: 'on',
    does: 'Range answers kept per hash prefix for the check at login only (`password.breachCheckAtLogin`); write-time checks never read it. Keyed on the prefix alone; an answer can be up to `ttlMs` old; an unavailable answer is never kept. `false` keeps none.',
  },
  {
    key: 'cache.ttlMs',
    type: 'number',
    default: '`3600000`',
    does: 'How long an answer is kept, in milliseconds.',
  },
  {
    key: 'cache.maxEntries',
    type: 'number',
    default: '`256`',
    does: "The most prefixes kept; the oldest goes first. Each holds that prefix's listed suffixes.",
  },
  {
    key: 'clock',
    type: 'Clock',
    default: 'the system clock',
    does: 'What the cache reads the time from.',
  },
];

export const session: readonly ConfigRow[] = [
  {
    key: 'session.absoluteTtl',
    type: 'Duration',
    default: "`'24h'`",
    does: 'A session without "remember me" ends this long after sign-in, however active it is. A persistent session cookie gets a `Max-Age` of at most 400 days even when this is longer.',
  },
  {
    key: 'session.rememberMeTtl',
    type: 'Duration',
    default: "`'30d'`",
    does: 'The absolute lifetime with "remember me". At most 400 days and the session store\'s `maxSessionTtlMs`.',
  },
  {
    key: 'session.idleTimeout',
    type: 'Duration | (context) => Duration',
    default: "`'30m'`, or `'7d'` with \"remember me\"",
    does: 'Ends sessions left open on a shared machine.',
  },
  {
    key: 'session.touchInterval',
    type: 'Duration',
    default: "`'60s'`",
    does: "Last-active is written at most this often, and only for a request that counts as activity (see the adapters' `touch` option). Must be shorter than the idle timeout: a fixed one is checked at startup, the value of an `idleTimeout` function at each sign-in.",
  },
  {
    key: 'session.maxPerUser',
    type: 'number | null',
    default: '`10`',
    does: 'The oldest sessions beyond the cap are evicted when a new one is issued. `null` for no cap.',
  },
  {
    key: 'session.attributes',
    type: 'AttributeSchema',
    default: 'none',
    does: 'A schema with a zod-style `parse`, run on every read. Required when you declare session attributes.',
  },
  {
    key: 'session.freshAuthAge',
    type: 'Duration',
    default: "`'10m'`",
    does: 'How recent a credential proof must be for the doors that ask for one: revoking another session or every other session, the email change, two-factor enrollment and management, step-up.',
  },
  {
    key: 'session.requireFreshAuth.revokeSession',
    type: 'boolean',
    default: '`true`',
    does: "Whether `sessions.revoke` asks for a proof inside `freshAuthAge` to end another device's session. `false` still needs a live session of the same user.",
  },
  {
    key: 'session.requireFreshAuth.revokeOtherSessions',
    type: 'boolean',
    default: '`true`',
    does: 'Whether `sessions.revokeOthers` asks for a proof inside `freshAuthAge`. `false` still needs a live session of the same user.',
  },
];

export const sessionCookie: readonly ConfigRow[] = [
  {
    key: 'session.cookie.name',
    type: 'string',
    default: "`'session'`",
    does: 'Base name; `__Host-session` when Secure. Letters, digits, `_` and `-` only.',
  },
  {
    key: 'session.cookie.secure',
    type: 'boolean',
    default: '`true`',
    does: 'Turn it off only for plain-HTTP local development. Off also drops the `__Host-` prefix.',
  },
  {
    key: 'session.cookie.sameSite',
    type: "'lax' | 'strict' | 'none' | (origin) => SameSite",
    default: "`'lax'`",
    does: 'Keeps the cookie off cross-site subrequests and form posts while links into the site still work.',
  },
];

export const email: readonly ConfigRow[] = [
  {
    key: 'email.normalize',
    type: "'standard' | 'ascii' | 'unicode' | (email) => string | null",
    default: "`'standard'`",
    does: 'How every address is normalised before it is compared, stored or used as a counter key. An unknown name is refused at startup.',
  },
  {
    key: 'email.domainPolicy',
    type: "{ allow?: string[]; deny?: string[] } | (domain) => 'allow' | 'deny'",
    default: 'none',
    does: 'Which domains may bring an address in, at sign-up, email change, invitations and a first OAuth sign-in. `example.com` is that domain only, `*.example.com` its subdomains; `deny` wins. Refused with `email_domain_not_allowed`. An invalid rule is refused at startup.',
  },
];

export const registration: readonly ConfigRow[] = [
  {
    key: 'registration.revealExisting',
    type: 'boolean',
    default: '`false`',
    does: 'A taken address gets the same answer as a new one, and its owner an `account-exists` mail. `true` answers `email_in_use`.',
  },
  {
    key: 'registration.autoLogin',
    type: 'boolean',
    default: '`false`',
    does: 'Issue a session on registration. Allowed only with `revealExisting`.',
  },
];

export const accounts: readonly ConfigRow[] = [
  {
    key: 'accounts.revealDisabled',
    type: 'boolean',
    default: '`false`',
    does: 'Answer `account_disabled` to a sign-in of a disabled account once its password and second factor proved correct, instead of `invalid_credentials`. Needs a user store with the disabled state. See [Closing accounts](/auth/build/closing-accounts/).',
  },
  {
    key: 'accounts.deletion.gracePeriod',
    type: 'Duration',
    default: 'none',
    does: '`accounts.requestDeletion` closes the account at once and mails a cancel link; your job erases it when the period ends. At least `1h`. Left out, the request erases the account at once. Needs `schedule` and `urls.cancelAccountDeletion`. See [Account deletion](/auth/build/account-deletion/).',
  },
  {
    key: 'accounts.deletion.schedule',
    type: '(job: AccountDeletionJob) => Promise<void>',
    default: 'none',
    does: 'Required with `gracePeriod`: hand `{ userId, deleteAt, scopes? }` to your queue and run `auth.jobs.processAccountDeletion(job)` at `deleteAt`. A throw refuses the request before anything is written.',
  },
  {
    key: 'accounts.deletion.tombstone',
    type: 'boolean',
    default: '`false`',
    does: 'Keep the user row as a soft-deleted tombstone, its address replaced by a keyed hash and its password hash cleared, instead of deleting it. Needs a user store that soft-deletes.',
  },
  {
    key: 'accounts.export.auditRequestMeta',
    type: "'none' | 'all'",
    default: "`'none'`",
    does: "What an account export keeps of each audit row's request: `'none'` its type and time only, `'all'` its IP address and user agent too. A row is filed under the account it is about, so a support agent's request and an attacker's failed sign-in carry their own address: `'all'` hands those to the user. See [Access requests](/auth/build/account-deletion/#access-requests).",
  },
];

export const emailVerification: readonly ConfigRow[] = [
  {
    key: 'emailVerification.kind',
    type: "'code' | 'link' | 'both'",
    default: "`'code'`",
    does: "A code typed by the signed-in user ties the proof to that account's session. `'link'` mails a link instead; `'both'` mails a code and a link that are one verification, so spending either spends both. `'link'` and `'both'` need `urls.verifyEmail`.",
  },
  {
    key: 'emailVerification.ttl',
    type: 'Duration',
    default: "`'15m'` for codes and `'both'`, `'24h'` for links",
    does: 'A short code is guessable over time, so it lives briefly; a 32-byte link is not, so it can wait in an inbox.',
  },
  {
    key: 'emailVerification.digits',
    type: 'number',
    default: '`8`',
    does: "The auth guide's length. Must be 6 to 9.",
  },
  {
    key: 'emailVerification.maxAttempts',
    type: 'number',
    default: '`5`',
    does: 'Wrong guesses per code, counted atomically before each comparison.',
  },
  {
    key: 'emailVerification.linkWithoutSession',
    type: 'boolean',
    default: '`false`',
    does: "Link verification only (`'link'` or `'both'`). Also accepts a valid link opened with no session, and signs nobody in.",
  },
];

export const passwordReset: readonly ConfigRow[] = [
  {
    key: 'passwordReset.kind',
    type: "'link' | 'code'",
    default: "`'link'`",
    does: "A single-use link of 32 random bytes. `'code'` mails digits exchanged for a short ticket. Links need `urls.resetPassword`.",
  },
  {
    key: 'passwordReset.ttl',
    type: 'Duration',
    default: "`'1h'` for links, `'15m'` for codes",
    does: 'Long enough to reach the inbox, short enough that an old mail is useless.',
  },
  { key: 'passwordReset.digits', type: 'number', default: '`8`', does: 'Must be 6 to 9.' },
  {
    key: 'passwordReset.maxAttempts',
    type: 'number',
    default: '`5`',
    does: 'Wrong guesses per code.',
  },
  {
    key: 'passwordReset.ticketTtl',
    type: 'Duration',
    default: "`'10m'`",
    does: 'How long the ticket a verified code becomes can set the password.',
  },
  {
    key: 'passwordReset.enqueue',
    type: '(job) => Promise<void>',
    default: 'none',
    does: 'Puts the request on your queue; your worker calls `auth.jobs.processPasswordReset(job)`.',
  },
  {
    key: 'passwordReset.markEmailVerified',
    type: 'boolean',
    default: '`true`',
    does: 'A completed reset proves the mailbox, so it marks the address verified.',
  },
];

export const emailChange: readonly ConfigRow[] = [
  {
    key: 'emailChange.kind',
    type: "'code' | 'link'",
    default: "`'code'`",
    does: "A code typed in the signed-in session of the same account. `'link'` needs `urls.confirmEmailChange` and works only in such a session.",
  },
  {
    key: 'emailChange.ttl',
    type: 'Duration',
    default: "`'15m'` for codes, `'1h'` for links",
    does: 'How long the code or link works.',
  },
  { key: 'emailChange.digits', type: 'number', default: '`8`', does: 'Must be 6 to 9.' },
  {
    key: 'emailChange.maxAttempts',
    type: 'number',
    default: '`5`',
    does: 'Wrong guesses per code, counted atomically before each comparison.',
  },
  {
    key: 'emailChange.revertTtl',
    type: 'Duration',
    default: "`'7d'`",
    does: 'How long the revert link mailed to the old address works. Shorter is refused: the owner may be away for a week.',
  },
  {
    key: 'emailChange.blockAfterRevert',
    type: 'Duration',
    default: "`'30d'`",
    does: 'After a revert, how long the account may not change to the address it lost.',
  },
];

export const urls: readonly ConfigRow[] = [
  {
    key: 'urls.verifyEmail',
    type: '(token) => string',
    default: 'none',
    does: 'Required for link verification.',
  },
  {
    key: 'urls.resetPassword',
    type: '(token) => string',
    default: 'none',
    does: 'Required for link resets, which are the default, so most apps set it.',
  },
  {
    key: 'urls.confirmEmailChange',
    type: '(token) => string',
    default: 'none',
    does: 'Required for link email changes.',
  },
  {
    key: 'urls.revertEmailChange',
    type: '(token) => string',
    default: 'none',
    does: 'The revert link of an email change; the email change flows throw without it.',
  },
  {
    key: 'urls.cancelAccountDeletion',
    type: '(token) => string',
    default: 'none',
    does: 'The link that keeps an account whose owner asked to delete it; required with `accounts.deletion.gracePeriod`.',
  },
];

export const lockout: readonly ConfigRow[] = [
  {
    key: 'throttle.lockout.perAccountIp',
    type: 'RateLimitRule',
    default: "5 per `'15m'`",
    does: 'Stops one source guessing at one account without touching the owner on another network.',
  },
  {
    key: 'throttle.lockout.perAccount',
    type: 'RateLimitRule',
    default: "10 per `'15m'`",
    does: 'Against guessing spread over many sources: close to one attempt a minute. Spending it locks the account.',
  },
  {
    key: 'throttle.lockout.baseLock',
    type: 'Duration',
    default: "`'5m'`",
    does: 'The first lock. Each further lock multiplies it by 3.',
  },
  {
    key: 'throttle.lockout.maxLock',
    type: 'Duration',
    default: "`'1h'`",
    does: 'Cap on a single temporary lock.',
  },
  {
    key: 'throttle.lockout.durations',
    type: 'Duration[]',
    default: 'none',
    does: 'Your own ladder of lock durations in place of `baseLock` and `maxLock`: lock N lasts entry N, the last repeats. See [Lock durations](#lock-durations).',
  },
  {
    key: 'throttle.lockout.quietPeriod',
    type: 'Duration',
    default: "`'24h'`",
    does: 'The backoff resets only after this long without a new lock.',
  },
  {
    key: 'throttle.lockout.perDevice',
    type: 'RateLimitRule',
    default: "5 per `'15m'`",
    does: "Under a lock, the attempts a trusted device gets, and the budget all of an account's devices share.",
  },
  {
    key: 'throttle.lockout.deviceMaxAge',
    type: 'Duration',
    default: "`'30d'`",
    does: "The oldest trusted-device cookie accepted, checked on use. At most 400 days, and at least a minute (the clock skew a device cookie is allowed) shorter than the session store's `epochTtlMs`.",
  },
  {
    key: 'throttle.lockout.permanent',
    type: '{ afterLocks, trustedDevices? }',
    default: 'off',
    does: 'Opt in to a lock that holds until an admin clears it. See [The permanent tier](#the-permanent-tier).',
  },
  {
    key: 'throttle.lockout.permanent.trustedDevices',
    type: 'boolean',
    default: '`true`',
    does: "Whether the owner's trusted-device cookies still sign in through a permanent lock.",
  },
  {
    key: 'throttle.lockout.revealLocked',
    type: 'boolean',
    default: '`false`',
    does: 'Answer `account_locked` from login, with `retryAfterSeconds` for a temporary lock, instead of `invalid_credentials`.',
  },
  {
    key: 'throttle.lockout.countSuccesses',
    type: 'boolean',
    default: '`true`',
    does: 'Whether a correct password spends `perAccount`. `false`: a completed sign-in hands its slot back, so only failures count. See [Counting successes](#counting-successes).',
  },
  {
    key: 'throttle.lockout.sessionProofs',
    type: "'lockout' | 'door'",
    default: "`'lockout'`",
    does: "What bounds the password proved again at `reauthenticate` and `changePassword`: login's budgets, or (`'door'`) only each door's own limit, so a stolen session cannot lock the owner out by guessing passwords at these two doors. Wrong second-factor codes at a step-up still lock the factor and count toward the permanent tier. See [Session proofs out of the lockout](#session-proofs-out-of-the-lockout).",
  },
];

/** How a per-IP limit names its caller. */
export const ipKeys: readonly ConfigRow[] = [
  {
    key: 'throttle.ipv6Prefix',
    type: 'number',
    default: '`64`',
    does: 'The IPv6 network, in bits, that every per-IP limit counts as one caller. Must be a whole number from 32 to 128. See [Per-IP keys](#per-ip-keys).',
  },
];

/** `throttle.doors`: the key is the door, `does` is what the limit is keyed by. */
export const doors: readonly ConfigRow[] = [
  { key: 'login', default: "10 per `'1m'`", does: 'IP' },
  { key: 'register', default: "10 per `'1m'`", does: 'IP' },
  { key: 'password-reset-request', default: "10 per `'1m'`", does: 'IP' },
  {
    key: 'password-reset-mail',
    default: "3 per `'1h'`",
    does: 'User: reset mails one account can receive. Spent before the mail is handed over.',
  },
  { key: 'password-reset', default: "10 per `'1m'`", does: 'IP' },
  { key: 'password-reset-code', default: "10 per `'1m'`", does: 'IP' },
  {
    key: 'password-reset-code-address',
    default: "5 per `'15m'`",
    does: 'Address: code guesses for one email from every IP.',
  },
  { key: 'email-verification', default: "10 per `'1m'`", does: 'IP' },
  {
    key: 'email-verification-request',
    default: "3 per `'1h'`",
    does: 'User: verification mails one account can request. Spent before the mail is handed over.',
  },
  {
    key: 'email-verification-resend',
    default: "10 per `'1m'`",
    does: 'IP: asking for a verification mail without a session.',
  },
  {
    key: 'email-verification-address',
    default: "3 per `'1h'`",
    does: 'Address: verification mails asked for without a session, for one email from every IP, in fixed windows. Spent before the lookup; past it nothing is mailed and the answer stays the same.',
  },
  {
    key: 'password-change',
    default: "5 per `'5m'`",
    does: "User. Each attempt also spends login's lockout budgets (`throttle.lockout`).",
  },
  {
    key: 'reauthenticate',
    default: "5 per `'5m'`",
    does: "User. Each attempt also spends login's lockout budgets (`throttle.lockout`).",
  },
  {
    key: 'email-change-request',
    default: "3 per `'1h'`",
    does: 'User: email change requests one account can make. Spent before the mail is handed over.',
  },
  {
    key: 'email-change-address',
    default: "3 per `'1h'`",
    does: 'Address: email change requests naming one new address, from every account.',
  },
  { key: 'email-change', default: "10 per `'1m'`", does: 'IP: confirming an email change.' },
  { key: 'email-change-revert', default: "10 per `'1m'`", does: 'IP: using a revert link.' },
  {
    key: 'account-deletion-cancel',
    default: "10 per `'1m'`",
    does: 'IP: opening or using a deletion cancel link.',
  },
  {
    key: 'account-export',
    default: "3 per `'1h'`",
    does: "User: the owner's exports of their own account (`accounts.exportOwnData`), spent once every check passed. Support's `accounts.exportData` has no limit: throttle that route yourself.",
  },
  {
    key: 'login-daily',
    default: "100 per `'24h'`",
    does: 'IP: failed sign-ins across every account; a correct password spends nothing. Spent, it answers like a wrong password. Shared addresses share it: see [Daily budgets](#daily-budgets).',
  },
  {
    key: 'register-daily',
    default: "50 per `'24h'`",
    does: 'IP: every sign-up attempt, taken address or new. See [Daily budgets](#daily-budgets).',
  },
];

export const collaborators: readonly ConfigRow[] = [
  {
    key: 'captcha',
    type: 'CaptchaVerifier',
    default: 'none',
    does: 'Checked on login, register, the reset request and a verification resend without a session. Fails closed with `captcha_unavailable`.',
  },
  {
    key: 'audit',
    type: 'AuditSink',
    default: 'none',
    does: 'Every flow emits an event for each success and each refusal, with the internal `reason`.',
  },
  {
    key: 'hooks',
    type: 'AuthHooks',
    default: 'none',
    does: 'Functions the flows call at fixed points. A hook can refuse with `refuse(code, reason)`.',
  },
  {
    key: 'plugins',
    type: 'AuthPlugin[]',
    default: '`[]`',
    does: "Plugins add hooks and flows, never endpoints. A plugin's flows appear on the auth object under its `id`.",
  },
  {
    key: 'logger',
    type: 'Logger',
    default: 'silent',
    does: 'Where the package reports what it cannot return. Messages never carry secrets.',
  },
  {
    key: 'metrics',
    type: 'Metrics',
    default: 'no-op',
    does: 'Counters such as breach check outages and door refusals. Labels never carry user input.',
  },
  {
    key: 'background.waitUntil',
    type: '(promise) => void',
    default: 'none',
    does: "Handed every background task's promise as it starts, so a runtime that freezes after the response keeps it alive.",
  },
  {
    key: 'background.timeout',
    type: 'Duration',
    default: 'none',
    does: 'Stop waiting on a task after this long; logged and counted as `timed_out`. The task is not cancelled.',
  },
  {
    key: 'background.maxPending',
    type: 'number',
    default: 'none',
    does: 'While this many tasks are still running, new ones are dropped, logged and counted as `dropped`. Audit rows and the `email-changed` mail are never dropped.',
  },
  {
    key: 'clock',
    type: 'Clock',
    default: 'system clock',
    does: 'Injectable so tests move time instead of sleeping.',
  },
  {
    key: 'random',
    type: 'RandomSource',
    default: '`crypto.getRandomValues`',
    does: 'Injectable for tests.',
  },
  {
    key: 'allowTestHelpers',
    type: 'boolean',
    default: '`false`',
    does: 'Tests only. A process that loaded `@noctcore/auth/testing` needs it, and it is refused under `NODE_ENV` production. See [Testing your app](/auth/build/testing-your-app/).',
  },
];

export const turnstileOptions: readonly ConfigRow[] = [
  { key: 'secret', type: 'string', default: 'required', does: "Your Turnstile site's secret key." },
  {
    key: 'expectedHostnames',
    type: 'string[]',
    default: 'none',
    does: 'Hostnames the widget may be served from. Strongly recommended.',
  },
  {
    key: 'checkAction',
    type: 'boolean',
    default: 'off',
    does: "Require the widget's `action` to equal the door name (`login`, `register`, ...).",
  },
  {
    key: 'timeoutMs',
    type: 'number',
    default: '`5000`',
    does: 'How long to wait for the provider, in milliseconds.',
  },
  {
    key: 'fetch',
    type: 'typeof fetch',
    default: 'global `fetch`',
    does: 'The fetch to call it with.',
  },
  {
    key: 'onResult',
    type: '(outcome) => void',
    default: 'none',
    does: 'Called with every outcome, to log or count it. Not awaited.',
  },
  {
    key: 'logger',
    type: 'Logger',
    default: 'silent',
    does: 'Where a throw from `onResult` is reported.',
  },
];

export const oauthOptions: readonly ConfigRow[] = [
  {
    key: 'store',
    type: 'ProviderAccountStore',
    default: 'required',
    does: 'Provider accounts, keyed on provider and subject. `PrismaProviderAccountStore` from `@noctcore/auth-prisma`.',
  },
  {
    key: 'stateStore',
    type: 'TokenStore',
    default: '`stores.tokens`',
    does: 'Where the states of sign-ins in progress are kept. Needed when your token table has a foreign key to your users, which refuses a state (it has no user yet). See [Where the state is kept](/auth/build/oidc/#where-the-state-is-kept).',
  },
  {
    key: 'providers',
    type: 'OAuthProvider[]',
    default: 'required',
    does: '`oidc({ ... })`, or your own provider. Ids must be unique.',
  },
  {
    key: 'returnTo.allowed',
    type: 'string[]',
    default: 'none',
    does: 'App paths a sign-in may land on: exact paths, or prefixes ending in `/`. Anything else lands on `fallback`.',
  },
  {
    key: 'returnTo.fallback',
    type: 'string',
    default: "`'/'`",
    does: 'Where a sign-in lands without an allowed `returnTo`. Never used as a prefix.',
  },
  {
    key: 'autoLink',
    type: 'boolean',
    default: '`true`',
    does: "Link a sign-in to an existing account with the same address, only when the provider vouches for it, the account's own address is verified and it has no second factor. See [Account linking](/auth/learn/account-linking/).",
  },
  {
    key: 'tokens',
    type: '{ cipher } | false',
    default: '`false`',
    does: "Keep the provider's access and refresh tokens, encrypted with the cipher and bound to the user id.",
  },
  {
    key: 'http.fetch',
    type: 'typeof fetch',
    default: 'global `fetch`',
    does: 'For discovery, keys, the token endpoint and provider APIs.',
  },
  {
    key: 'http.timeout',
    type: 'Duration',
    default: "`'5s'`",
    does: 'Per request, at most a minute.',
  },
  {
    key: 'http.maxResponseBytes',
    type: 'number',
    default: '`65536`',
    does: 'The largest response body read.',
  },
  {
    key: 'perIp',
    type: 'AttemptRule',
    default: "10 per `'1m'`",
    does: 'Authorization requests and callbacks per client IP, each on its own.',
  },
  {
    key: 'perAccount',
    type: 'AttemptRule',
    default: "5 per `'1m'`",
    does: 'Callbacks per provider account, from every IP.',
  },
];

export const oidcOptions: readonly ConfigRow[] = [
  {
    key: 'id',
    type: 'string',
    default: 'required',
    does: 'Lowercase letters, digits and hyphens: the name in your routes.',
  },
  {
    key: 'issuer',
    type: 'string',
    default: 'required',
    does: 'An https URL, exactly as the discovery document states it.',
  },
  {
    key: 'clientId',
    type: 'string',
    default: 'required',
    does: 'The client registered with the provider.',
  },
  {
    key: 'clientSecret',
    type: 'string | null',
    default: 'none',
    does: 'Sent as HTTP Basic credentials. Leave it out for a public client (PKCE alone).',
  },
  {
    key: 'redirectUri',
    type: 'string',
    default: 'required',
    does: 'The one URI registered with the provider, never built from a request. Plain http only on a loopback host.',
  },
  {
    key: 'scopes',
    type: 'string[]',
    default: "`['openid', 'email']`",
    does: 'Must include `openid`.',
  },
  {
    key: 'algorithms',
    type: 'IdTokenAlgorithm[]',
    default: "`['RS256']`",
    does: 'The ID token signatures accepted. Add others only when your provider signs with them; HMAC and `none` are never accepted.',
  },
  {
    key: 'cacheTtl',
    type: 'Duration',
    default: "`'1h'`",
    does: 'How long the discovery document and key set are kept, at most a day.',
  },
];

export const argon2idOptions: readonly ConfigRow[] = [
  {
    key: 'memoryCost',
    type: 'number (KiB)',
    default: '`19456` (19 MiB)',
    does: "OWASP's memory floor. Raise it per machine; login rehashes old hashes, so raising it later costs nothing.",
  },
  {
    key: 'timeCost',
    type: 'number',
    default: '`3`',
    does: "The auth guide's pass count, stricter than OWASP's 2 at this memory.",
  },
  { key: 'parallelism', type: 'number', default: '`1`', does: "OWASP's recommendation." },
  {
    key: 'secret',
    type: 'string | Uint8Array',
    default: 'none',
    does: 'An optional pepper kept outside the database. Changing or losing it makes every hash unverifiable.',
  },
  {
    key: 'unsafeAllowWeakParameters',
    type: 'boolean',
    default: '`false`',
    does: "Parameters below every row of OWASP's equivalence table are refused unless this is set. Tests only.",
  },
];

export const apiKeysOptions: readonly ConfigRow[] = [
  {
    key: 'store',
    type: 'ApiKeyStore',
    default: 'required',
    does: '`PrismaApiKeyStore` from `@noctcore/auth-prisma`, or your own that passes `apiKeyStoreConformance`.',
  },
  {
    key: 'prefix',
    type: 'string',
    default: 'required',
    does: 'Your name for your keys (`acme` gives `acme_<key id>_<secret>`): 2 to 12 lowercase letters and digits, starting with a letter. Register it with secret scanners.',
  },
  {
    key: 'scopes',
    type: 'string[]',
    default: 'required',
    does: 'The allowlist, at least one scope, each 1 to 64 characters of lowercase letters, digits and `: . _ -`, none twice.',
  },
  {
    key: 'permits',
    type: '({ user, scope }) => boolean',
    default: 'required',
    does: 'Your permission check, asked for each scope at creation and on every `requireScope` with the owner as they stand now. A throw refuses.',
  },
  {
    key: 'isActive',
    type: "(user) => boolean | 'no-disabled-accounts'",
    default: 'required',
    does: "Asked on every verification after the secret matched; `false` stops every key of a user your app disabled. Pass the same check your own hooks use to disable accounts, or `'no-disabled-accounts'` (`NO_DISABLED_ACCOUNTS`) when your app never disables one. A throw refuses.",
  },
  {
    key: 'maxTtl',
    type: 'Duration',
    default: "`'365d'`",
    does: 'The longest expiry a key may be given.',
  },
  {
    key: 'allowNonExpiring',
    type: "'keys-never-expire'",
    default: 'off',
    does: "Allows `expiresIn: 'never'`. Any other value is refused; a warning is logged at startup while it is on.",
  },
  {
    key: 'revokeWithSessions',
    type: 'RevocationReason[]',
    default: "`['email-reverted', 'password-reset', 'oauth-link-raced']`",
    does: "Revocation reasons that also revoke every key of the user. The cost: a forgotten-password reset ends every key, CI ones included; leave `'password-reset'` out to keep them. `'oauth-link-raced'` also fires when the owner's own linking races their own sign-out everywhere, and then revokes every key too. Add `'revoke-all'` for sign out everywhere. A reason no built-in flow sends is logged as a warning at startup. The reasons of taking the account back revoke the keys in `secureAccount` and fail the flow when the key store fails.",
  },
  {
    key: 'lastUsedInterval',
    type: 'Duration',
    default: "`'5m'`",
    does: 'How stale `lastUsedAt` may get before a request writes it again.',
  },
  {
    key: 'perIp',
    type: 'AttemptRule',
    default: "20 per `'5m'`",
    does: 'Failed verifications per client IP. A full window refuses even the right secret from that address.',
  },
  {
    key: 'perKey',
    type: 'AttemptRule',
    default: "10 per `'15m'`",
    does: 'Failed verifications per key id, known or not. A full window refuses wrong secrets only, so a public key id cannot lock its owner out.',
  },
  {
    key: 'perUser',
    type: 'AttemptRule',
    default: "10 per `'1h'`",
    does: 'Keys one user may create.',
  },
  {
    key: 'maxPerUser',
    type: 'number',
    default: '`50`',
    does: 'Keys one user may hold at once, expired ones included until revoked.',
  },
  {
    key: 'grantTtl',
    type: 'Duration',
    default: "`'10m'`",
    does: 'How long a creation grant (`authorizeCreation`) can be redeemed; at most 15 minutes.',
  },
];

export const deviceCodeOptions: readonly ConfigRow[] = [
  {
    key: 'store',
    type: 'TokenStore',
    default: 'required',
    does: 'The token store the flows keep their state in; the one you give `createAuth` works. It needs `incrementAttemptsByHash`.',
  },
  {
    key: 'verificationUri',
    type: 'string',
    default: 'required',
    does: 'The page where a signed-in user types the code: `https`, or `http` on `localhost`, `.localhost` and `.test` names. No credentials or fragment. The start answer hands it to the CLI.',
  },
  {
    key: 'clients',
    type: 'Record<string, { name }>',
    default: 'required',
    does: 'The clients that may start a login: an id of 1 to 64 lowercase letters, digits and `. _ -`, and a name of 1 to 64 characters shown on the approval screen. A device code works only for the client that started it.',
  },
  {
    key: 'credential',
    type: "{ kind: 'session' } | { kind: 'api-key', apiKeys, expiresIn }",
    default: 'required',
    does: "What the CLI receives once approved: a session, or an API key made by the `apiKeys` plugin, which must be listed before `deviceCode`. `expiresIn` is at most that plugin's `maxTtl`.",
  },
  {
    key: 'scopes',
    type: 'string[]',
    default: 'none',
    does: 'Every scope a CLI may ask for at start, each also on the API keys allowlist. Closed by default, and not allowed with the session credential.',
  },
  {
    key: 'ttl',
    type: 'Duration',
    default: "`'10m'`",
    does: 'How long a code can be approved and polled; positive and at most 15 minutes.',
  },
  {
    key: 'interval',
    type: 'Duration',
    default: "`'5s'`",
    does: 'The poll interval the CLI is told to keep and the server enforces, whole seconds from 1 to 60.',
  },
  {
    key: 'locate',
    type: '(ip) => string | null',
    default: 'none',
    does: 'A rough location for the address a login started from, shown on the approval screen. Called once at start; `null`, junk or a throw shows none.',
  },
  {
    key: 'startsPerIp',
    type: 'AttemptRule',
    default: "10 per `'15m'`",
    does: 'Logins started per client IP.',
  },
  {
    key: 'approvalsPerUser',
    type: 'AttemptRule',
    default: "10 per `'15m'`",
    does: 'Code lookups and decisions per signed-in user, counted before the code is compared, right or wrong.',
  },
  {
    key: 'approvalsPerIp',
    type: 'AttemptRule',
    default: "20 per `'15m'`",
    does: 'Code lookups and decisions per client IP, counted before the code is compared, right or wrong.',
  },
  {
    key: 'approvalsSiteWide',
    type: 'AttemptRule',
    default: "3000 per `'15m'`",
    does: 'Code lookups and decisions across the whole site, counted before the code is compared, right or wrong. A full window refuses every one until it resets, and its first refusal writes one `rate_limit.exceeded` row (`device-approve-site`): the bound on guessing with many accounts and addresses, at the price that a guesser can pause approvals for the window. Leave room for your real approvals, which take a lookup and a decision each.',
  },
];

export const redisStoresOptions: readonly ConfigRow[] = [
  {
    key: 'prefix',
    type: 'string',
    default: "`'auth:'`",
    does: 'Key prefix, so several apps can share one Redis.',
  },
  {
    key: 'maxSessionTtl',
    type: 'Duration',
    default: "`'30d'`",
    does: 'The longest session the store holds. At least your `session.rememberMeTtl`; `createAuth` refuses a longer session.',
  },
  {
    key: 'epochTtl',
    type: 'Duration',
    default: "`'90d'`",
    does: "How long a user's revocation epoch outlives its last write. Must be longer than `maxSessionTtl`, and at least a minute (the clock skew a device cookie is allowed) longer than `throttle.lockout.deviceMaxAge` and a two-factor `trustedDevices.ttl`.",
  },
  { key: 'clock', type: 'Clock', default: 'system clock', does: 'For tests.' },
];

export const prismaSessionStoreOptions: readonly ConfigRow[] = [
  {
    key: 'client',
    type: 'PrismaSessionClient',
    default: 'required',
    does: 'Your `PrismaClient`: tagged-template raw SQL and the interactive transaction `create` runs in. Its connections need the auth tables on their `search_path`.',
  },
  {
    key: 'transaction',
    type: '{ maxWait?, timeout? }',
    default: "Prisma's defaults",
    does: 'Limits, in ms, of the `create` transaction: the wait for a connection and the longest it may run.',
  },
];

export const prismaCounterStoreOptions: readonly ConfigRow[] = [
  {
    key: 'client',
    type: 'PrismaRawClient',
    default: 'required',
    does: 'Your `PrismaClient` (tagged-template raw SQL only).',
  },
  {
    key: 'clock',
    type: 'Clock',
    default: 'system clock',
    does: "Turns the database's remaining window into `resetAt`. For tests.",
  },
];

export const deleteExpiredOptions: readonly ConfigRow[] = [
  {
    key: 'batchSize',
    type: 'number',
    default: '`1000`',
    does: 'Rows per `DELETE` statement; batches run until one deletes fewer.',
  },
  {
    key: 'graceMs',
    type: 'number',
    default: '`60_000`',
    does: 'How long past `validUntil` a row must be before it is deleted, a margin for a database clock that is stepped back.',
  },
  {
    key: 'tables',
    type: "('sessions' | 'counters')[]",
    default: 'both',
    does: 'Which tables to sweep: leave out one you do not use.',
  },
];

export const legacySessionsOptions: readonly ConfigRow[] = [
  {
    key: 'take',
    type: '(id) => Promise<LegacySession | null>',
    default: 'required',
    does: 'Removes and returns, in one atomic step, the old session stored under `id` (the SHA-256 hex of the cookie token).',
  },
  {
    key: 'maxTtl',
    type: 'Duration',
    default: 'required',
    does: 'The longest an adopted session lives, from its `createdAt`. Set it to `session.rememberMeTtl`.',
  },
  { key: 'clock', type: 'Clock', default: 'system clock', does: 'For tests.' },
  {
    key: 'logger',
    type: 'Logger',
    default: 'none',
    does: 'Told about a malformed old session it dropped, with the user id only.',
  },
];

export const prismaStoresOptions: readonly ConfigRow[] = [
  {
    key: 'delegate',
    type: 'PrismaUserDelegate',
    default: 'required',
    does: '`prisma.user`, or whichever model holds your accounts.',
  },
  {
    key: 'tokenDelegate',
    type: 'PrismaAuthTokenDelegate',
    default: 'required',
    does: '`prisma.authToken`.',
  },
  {
    key: 'fields',
    type: 'UserFields',
    default: '`id`, `email`, `emailVerified`, `passwordHash`, `deletedAt`',
    does: 'Column names on your user model. `deletedAt: null` turns soft deletion off. `disabledAt` (off unless named) gives the store the disabled state, with `disabledReason` and `disabledBy` beside it; account deletion also needs `disabledRef` (off unless named): see [Closing accounts](/auth/build/closing-accounts/). `pendingActions` (off unless named) gives the store the actions a user must finish at sign-in: see [Required actions](/auth/build/required-actions/).',
  },
  {
    key: 'select',
    type: 'Record<string, true>',
    default: 'none',
    does: 'Extra columns to read for your own user type.',
  },
  {
    key: 'toUser',
    type: '(row) => U',
    default: 'the four auth fields',
    does: 'Maps a row to your user type.',
  },
  {
    key: 'createData',
    type: '(input) => object',
    default: 'none',
    does: 'Values for your other required columns on sign-up, such as a tenant or a display name.',
  },
  {
    key: 'writeWhere',
    type: 'Record<string, unknown>',
    default: 'none',
    does: 'A Prisma `where` a row must also match to take a new password hash, a verified mark or an email change, such as `{ leftOrgAt: null }`. It is in the same UPDATE, so a row that stops matching after your `beforePasswordReset` hook still refuses the write. Reads, login and an email revert are left alone. Startup refuses anything but a plain, non-empty object without `undefined` inside. See [Guarding writes with `writeWhere`](#guarding-writes-with-writewhere).',
  },
];

export const nestjsAdapterOptions: readonly ConfigRow[] = [
  {
    key: 'touch',
    type: 'boolean | (request: TouchRequest) => boolean',
    default: '`true`',
    does: 'Whether a request counts as activity for the idle timeout. A predicate sees `{ method, path, headers }` and returns false for a poll. `false` touches on no request.',
  },
];

export const trpcAdapterOptions: readonly ConfigRow[] = [
  {
    key: 'touch',
    type: 'boolean | (path: string) => boolean',
    default: '`true`',
    does: 'Whether a call counts as activity for the idle timeout. A predicate gets each procedure path of the request. `false` touches on no request.',
  },
  {
    key: 'meta.touch',
    type: 'false',
    default: 'none',
    does: 'On a procedure, `.meta({ touch: false })` marks it passive. A batch touches when any of its procedures is active.',
  },
];

export const csrfHandout: readonly ConfigRow[] = [
  {
    key: 'SessionCookies.csrfToken(request, response)',
    type: '{ csrfToken: string }',
    default: 'none',
    does: 'On NestJS, returns the CSRF token of the request for a client that cannot read the cookie, from a `@Public()` GET route, and marks the response `private, no-store` over any cache header the app sets later.',
  },
  {
    key: 'ctx.auth.csrfToken()',
    type: '{ csrfToken: string }',
    default: 'none',
    does: 'On tRPC, the same from a public query sent with GET. It throws on an unsafe method, a streamed batch and a subscription.',
  },
  {
    key: 'authResponseMeta(responseMeta?)',
    type: '(opts) => ResponseMeta',
    default: 'none',
    does: 'Wraps your tRPC `responseMeta` so its cache headers cannot replace the `private, no-store` on a response that carries a session or a cookie. Needed on the fetch adapter; the Node adapters hold the header anyway. Pass it to the tRPC handler.',
  },
];
