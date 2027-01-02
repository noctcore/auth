/**
 * `createAuth` wires the stores and collaborators into the flows, checks the
 * configuration once at startup, and namespaces every plugin's flows under its
 * id. It returns functions, not HTTP handlers: your router calls them and maps
 * the results onto responses with `toPublicError`.
 */
import { AuthCore } from './core/auth-core';
import { BackgroundTasks } from './core/background';
import type { Duration } from './shared/duration';
import {
  DEFAULT_DOOR_LIMITS,
  PER_ADDRESS_DOORS,
  type AccountDeletionJob,
  type AuthConfig,
  type AuthPlugin,
  type PasswordResetJob,
} from './core/config';
import { hookOwners, mergeHooks, type ValidatedSession } from './core/hooks';
import {
  auditPseudonym,
  cancelDeletion,
  deleteAccount,
  inspectDeletionCancel,
  processAccountDeletion,
  requestDeletion,
  type DeleteAccountInput,
  type RequestDeletionInput,
} from './flows/account-deletion';
import {
  exportAccountData,
  exportOwnData,
  type ExportDataInput,
  type ExportOwnDataInput,
} from './flows/account-export';
import {
  adminListSessions,
  adminRevokeAllSessions,
  adminRevokeSession,
  type AdminSessionRevokeInput,
  type AdminSessionsListInput,
  type AdminSessionsRevokeAllInput,
} from './flows/admin-sessions';
import {
  accountStatus,
  disableAccount,
  enableAccount,
  type DisableAccountInput,
  type EnableAccountInput,
} from './flows/accounts';
import type { PluginContext } from './core/plugin-context';
import { checkPlugins, namespacePluginFlows, type PluginFlows } from './core/plugins';
import { deriveKeys, toPreviousSecrets, toSecret } from './crypto/keys';
import { ROOT_KEY_PURPOSE } from './crypto/purposes';
import { cryptoRandom } from './crypto/random';
import * as emailChange from './flows/email-change';
import { clearEmailRevertLockout, lockoutHooks } from './flows/email-lockout';
import { heldAccount, isAddressHeld } from './flows/email-reservation';
import * as verification from './flows/email-verification';
import { resendEmailVerification } from './flows/email-verification-resend';
import { sendLockNotice } from './flows/lock-notice';
import { login, type LoginInput } from './flows/login';
import { clearLock, inspectLock, type LockTarget } from './flows/lockout-admin';
import { permanentLockHooks } from './flows/permanent-lock';
import { changePassword, reauthenticate } from './flows/password-change';
import {
  inspectPasswordReset,
  resetPassword,
  revokePasswordResets,
  verifyPasswordResetCode,
} from './flows/password-reset';
import {
  adminSendPasswordReset,
  processPasswordReset,
  requestPasswordReset,
  type AdminPasswordResetInput,
} from './flows/password-reset-request';
import {
  clearAction,
  listPendingActions,
  requireAction,
  type ClearActionInput,
  type RequireActionInput,
} from './flows/pending-actions';
import { register, type RegisterInput } from './flows/register';
import { resolveSettings } from './flows/resolve-settings';
import {
  listSessions,
  logout,
  revokeAllSessions,
  revokeOtherSessions,
  revokeSession,
} from './flows/session-management';
import { guardedMetrics } from './core/guarded-metrics';
import { recordProductionFacts } from './core/production-check';
import { assertTestHelpers, recordTestHelpersAllowed } from './shared/test-helpers';
import { requireFreshAuth, validateRequest } from './flows/session-validation';
import {
  deviceCookieName,
  parseCookieHeader,
  resolveSameSite,
  sessionCookieName,
} from './http/cookie';
import { DEFAULT_PASSWORD_POLICY } from './password/policy';
import { systemClock } from './ports/clock';
import { guardedLogger } from './ports/guarded-logger';
import { noopMetrics, silentLogger } from './ports/logger';
import type { AuthUser, SessionStore, StoredSession } from './ports/stores';
import { SessionManager } from './session/session-manager';
import { assertBoolean, assertString } from './shared/config-checks';
import { resolveEmailNormalizer } from './shared/email';
import { resolveEmailDomainPolicy } from './shared/email-domains';
import { AuthConfigError } from './shared/errors';
import type { RequestMeta } from './shared/meta';
import { DEVICE_CLOCK_SKEW_MS } from './shared/clock-skew';
import { errorClassName } from './shared/describe-error';
import { DoorRules } from './throttle/door-rules';
import { Throttle } from './throttle/throttle';
import { OneTimeTokens } from './tokens/one-time-tokens';

function assertRequiredConfig<U extends AuthUser, A, P extends readonly AuthPlugin[]>(
  config: AuthConfig<U, A, P>,
): void {
  const { stores } = config;

  if (!stores?.users || !stores.sessions || !stores.tokens || !stores.counters) {
    throw new AuthConfigError(
      'stores.users, stores.sessions, stores.tokens and stores.counters are required',
    );
  }

  if (!config.password?.hasher) throw new AuthConfigError('password.hasher is required');
  if (!config.mailer) throw new AuthConfigError('mailer is required');

  assertOptionalPorts(config);
  assertDisabledState(config);
  assertPendingActions(config);
}

/**
 * The pending actions are all three user store methods or none: a store that
 * could write them but not read them would confine no session.
 */
function assertPendingActions<U extends AuthUser, A, P extends readonly AuthPlugin[]>(
  config: AuthConfig<U, A, P>,
): void {
  const { users } = config.stores;

  const present = (
    ['findPendingActions', 'addPendingAction', 'removePendingAction'] as const
  ).filter((method) => typeof users[method] === 'function').length;

  if (present !== 0 && present !== 3)
    throw new AuthConfigError(
      'stores.users must have all of findPendingActions, addPendingAction and removePendingAction, or none',
    );

  if (config.password.requireChangeOnBreach === true && present === 0)
    throw new AuthConfigError(
      'password.requireChangeOnBreach needs a user store with the pending actions (findPendingActions, addPendingAction, removePendingAction)',
    );
}

/**
 * The disabled state is all three user store methods or none: a store that
 * could write it but not read it would close accounts no flow refuses.
 */
function assertDisabledState<U extends AuthUser, A, P extends readonly AuthPlugin[]>(
  config: AuthConfig<U, A, P>,
): void {
  const { users } = config.stores;

  const present = (['findDisabled', 'disableAccount', 'enableAccount'] as const).filter(
    (method) => typeof users[method] === 'function',
  ).length;

  if (present !== 0 && present !== 3)
    throw new AuthConfigError(
      'stores.users must have all of findDisabled, disableAccount and enableAccount, or none',
    );

  assertBoolean('accounts.revealDisabled', config.accounts?.revealDisabled);

  if (config.accounts?.revealDisabled === true && present === 0)
    throw new AuthConfigError(
      'accounts.revealDisabled needs a user store with the disabled state (findDisabled, disableAccount, enableAccount)',
    );
}

/**
 * Two optional collaborators read by truthiness: a string such as "false"
 * from the environment would count as configured, and the first sign-up or
 * login would throw calling it instead of the app refusing to start.
 */
function assertOptionalPorts<U extends AuthUser, A, P extends readonly AuthPlugin[]>(
  config: AuthConfig<U, A, P>,
): void {
  const breachCheck: unknown = config.password.breachCheck;

  if (
    breachCheck !== undefined &&
    breachCheck !== null &&
    breachCheck !== false &&
    typeof breachCheck !== 'function'
  )
    throw new AuthConfigError(
      'password.breachCheck must be a breach checker, such as pwnedPasswords(), or false',
    );

  assertBoolean('password.breachCheckAtLogin', config.password.breachCheckAtLogin);

  if (config.password.breachCheckAtLogin === true && !breachCheck)
    throw new AuthConfigError('password.breachCheckAtLogin needs password.breachCheck');

  assertBoolean('password.requireChangeOnBreach', config.password.requireChangeOnBreach);

  if (config.password.requireChangeOnBreach === true && config.password.breachCheckAtLogin !== true)
    throw new AuthConfigError('password.requireChangeOnBreach needs password.breachCheckAtLogin');

  const captcha: unknown = config.captcha;

  if (
    captcha !== undefined &&
    captcha !== null &&
    typeof (captcha as { verify?: unknown }).verify !== 'function'
  )
    throw new AuthConfigError('captcha must be a captcha verifier, such as turnstile({ ... })');
}

/** A limit the session store declares, refused unless it is a positive number (fail closed). */
function declaredLimit(
  store: SessionStore,
  field: 'maxSessionTtlMs' | 'epochTtlMs',
): number | undefined {
  const value: unknown = store[field];

  if (value === undefined) return undefined;

  if (typeof value !== 'number' || !(value > 0))
    throw new AuthConfigError(`The session store's ${field} must be a positive number of ms`);

  return value;
}

/** Refuses session lifetimes longer than the store promises to keep its revocation fence. */
function assertStoreOutlivesSessions<A>(store: SessionStore, sessions: SessionManager<A>): void {
  const storeLimit = declaredLimit(store, 'maxSessionTtlMs');
  const longest = Math.max(sessions.absoluteTtlMs, sessions.rememberMeTtlMs);

  if (storeLimit !== undefined && longest > storeLimit) {
    throw new AuthConfigError(
      `The session store guards sessions up to ${storeLimit} ms, but sessions may last ${longest} ms: raise the store's maxSessionTtl or lower session.rememberMeTtl`,
    );
  }
}

/** The keys of `options` whose value is neither undefined nor null, so a spread over defaults keeps them. */
function definedKeys<T extends object>(options: T | undefined): Partial<T> {
  return Object.fromEntries(
    Object.entries(options ?? {}).filter(([, value]) => value !== undefined && value !== null),
  ) as Partial<T>;
}

/**
 * Refuses a device token that could outlive the store's epoch: the epoch is
 * the token's only revocation fence, and a lapsed epoch reads as 0 again, so a
 * revoked token would verify once more. The token's `issuedAt` comes from the
 * issuing server's clock and may sit up to `DEVICE_CLOCK_SKEW_MS` ahead, so
 * the max age plus that margin must fit inside the epoch TTL.
 */
function assertStoreOutlivesDeviceTokens(store: SessionStore, deviceMaxAgeMs: number): void {
  const epochLimit = declaredLimit(store, 'epochTtlMs');

  if (epochLimit !== undefined && deviceMaxAgeMs + DEVICE_CLOCK_SKEW_MS > epochLimit) {
    throw new AuthConfigError(
      `The session store keeps a revocation epoch for ${epochLimit} ms, but device tokens may last ${deviceMaxAgeMs} ms plus ${DEVICE_CLOCK_SKEW_MS} ms of clock skew: lower throttle.lockout.deviceMaxAge or raise the store's epochTtl`,
    );
  }
}

export function createAuth<
  U extends AuthUser,
  A = Record<string, never>,
  const P extends readonly AuthPlugin[] = [],
>(config: AuthConfig<U, A, P>) {
  // First: a production process with the testing entry point loaded stops
  // here, before any other check could be what it reports.
  const testHelpersAllowed = assertTestHelpers(config);

  assertRequiredConfig(config);

  const settings = resolveSettings(config);
  const secret = toSecret(config.secret);

  // The current secret first: it alone signs and stores, the previous ones only verify.
  const secrets: [Uint8Array, ...Uint8Array[]] = [
    secret,
    ...toPreviousSecrets(config.previousSecret, secret),
  ];

  const plugins = (config.plugins ?? []) as readonly AuthPlugin[];
  // One secret, a separate key per use: a code HMAC can never double as a device token.
  const codeKeys = deriveKeys(secrets, ROOT_KEY_PURPOSE.codes);
  const deviceKeys = deriveKeys(secrets, ROOT_KEY_PURPOSE.device);
  const pluginKeys = deriveKeys(secrets, ROOT_KEY_PURPOSE.plugins);
  const handleKeys = deriveKeys(secrets, ROOT_KEY_PURPOSE.sessionHandles);

  checkPlugins(plugins, { captcha: Boolean(config.captcha) });

  const clock = config.clock ?? systemClock;
  const random = config.random ?? cryptoRandom;
  const appLogger = config.logger ?? silentLogger;
  // A logger that throws is ignored, never thrown into a flow (ports/guarded-logger.ts).
  const logger = guardedLogger(appLogger);
  const appMetrics = config.metrics ?? noopMetrics;
  // A port that throws is logged, never thrown into a flow (guarded-metrics.ts).
  const metrics = guardedMetrics(appMetrics, logger);
  const background = new BackgroundTasks(logger, metrics, config.background);

  // What a hasher cannot say in its answer goes to the app's log (a PBKDF2
  // count the runtime refuses). Not the default silent logger: a hasher that
  // reports once would spend its one line on a logger that drops it. One
  // that throws here still hashes.
  try {
    if (appLogger !== silentLogger) config.password.hasher.useLogger?.(appLogger);
  } catch (error) {
    logger.error('The password hasher refused the logger', { error: errorClassName(error) });
  }

  const emails = resolveEmailNormalizer(config.email?.normalize, (message, details) =>
    logger.error(message, details ?? {}),
  );

  // After the normaliser: the rule entries are spelled the way it stores domains.
  const domains = resolveEmailDomainPolicy(config.email?.domainPolicy, emails, (message, details) =>
    logger.error(message, details ?? {}),
  );

  // A key left out, undefined or null keeps its default instead of overwriting it.
  const policy = { ...DEFAULT_PASSWORD_POLICY, ...definedKeys(config.password.policy) };

  // `NaN` passes every comparison: a `NaN` minimum would accept an empty password.
  if (!Number.isSafeInteger(policy.minLength))
    throw new AuthConfigError('password.policy.minLength must be a whole number');

  if (policy.minLength < 8)
    throw new AuthConfigError('password.policy.minLength must be at least 8');

  // And a `NaN` or infinite maximum would bound nothing.
  if (!Number.isSafeInteger(policy.maxLength) || policy.maxLength < policy.minLength) {
    throw new AuthConfigError(
      'password.policy.maxLength must be a whole number of at least password.policy.minLength',
    );
  }

  const cookie = config.session?.cookie ?? {};

  // A string "false" would read as on here, and as a different cookie name.
  assertBoolean('session.cookie.secure', cookie.secure);
  assertString('session.cookie.name', cookie.name);

  // Validates the cookie name now rather than on the first sign-in, and refuses
  // a fixed `SameSite=None` without Secure at boot. A function-valued SameSite
  // cannot be checked without a request, so it is checked by `resolveSameSite`
  // when a cookie is built.
  sessionCookieName(cookie);

  if (typeof cookie.sameSite !== 'function') resolveSameSite(cookie, undefined);

  const sessions = new SessionManager<A>(
    config.stores.sessions,
    config.session ?? {},
    clock,
    random,
    logger,
  );

  assertStoreOutlivesSessions(config.stores.sessions, sessions);

  const tokens = new OneTimeTokens(config.stores.tokens, clock, random, codeKeys);

  const throttle = new Throttle(
    config.stores.counters,
    clock,
    config.throttle?.lockout,
    config.throttle?.ipv6Prefix,
  );

  assertStoreOutlivesDeviceTokens(config.stores.sessions, throttle.deviceMaxAgeMs);

  // Only a store that can change emails can have an account in revert lockout.
  // A permanent lock without trusted devices refuses every session for the account.
  const coreHooks = [
    ...(typeof config.stores.users.changeEmail === 'function' ? [lockoutHooks(tokens)] : []),
    ...(throttle.permanentTier && !throttle.permanentDevices ? [permanentLockHooks(throttle)] : []),
  ];

  const core: AuthCore<U, A> = new AuthCore<U, A>({
    users: config.stores.users,
    sessions,
    tokens,
    throttle,
    hasher: config.password.hasher,
    policy,
    breachCheck: config.password.breachCheck || undefined,
    breachCheckAtLogin: config.password.breachCheckAtLogin === true,
    requireChangeOnBreach: config.password.requireChangeOnBreach === true,
    captcha: config.captcha,
    mailer: config.mailer,
    audit: config.audit,
    hooks: mergeHooks<U, A>([...coreHooks, ...plugins.map((p) => p.hooks), config.hooks]),
    sweepOwners: hookOwners('afterAccountDeleted', [
      ...coreHooks.map((hooks) => ['core', hooks] as const),
      ...plugins.map((p) => [p.id, p.hooks] as const),
      ['app', config.hooks] as const,
    ]),
    doors: new DoorRules({
      defaults: DEFAULT_DOOR_LIMITS,
      doors: config.throttle?.doors ?? {},
      perAddressDoors: PER_ADDRESS_DOORS,
      ipKey: (ip) => throttle.ipKey(ip),
    }),
    cookie,
    attributeSchema: config.session?.attributes,
    emails,
    domains,
    deviceKeys,
    handleKeys,
    pluginKeys,
    freshAuthAgeMs: settings.freshAuthAgeMs,
    revealDisabled: config.accounts?.revealDisabled === true,
    clock,
    random,
    logger,
    metrics,
    background,
    addressHeld: async (email) =>
      (await heldAccount({ tokens, users: config.stores.users }, email)) !== null,
    // Called only once `core` exists (a lock is reported by a flow).
    announceLock: (owner, lock, meta): Promise<void> =>
      sendLockNotice(core, owner, lock, meta, true),
  });

  const flows = {
    /** The name of the session cookie (`__Host-session` by default). */
    cookieName: sessionCookieName(cookie),
    /** Reads the session token out of a `Cookie` header. */
    readSessionToken: (cookieHeader: string | null | undefined) =>
      parseCookieHeader(cookieHeader).get(sessionCookieName(cookie)) ?? null,
    /** The name of the trusted-device cookie. */
    deviceCookieName: deviceCookieName(cookie),
    /** Reads the trusted-device token out of a `Cookie` header, for `login({ deviceToken })`. */
    readDeviceToken: (cookieHeader: string | null | undefined) =>
      parseCookieHeader(cookieHeader).get(deviceCookieName(cookie)) ?? null,
    register: (input: RegisterInput) => register(core, settings, input),
    login: (input: LoginInput) => login(core, input),
    logout: (input: { token: string | null | undefined; meta: RequestMeta }) => logout(core, input),
    validateRequest: (input: {
      token: string | null | undefined;
      meta?: RequestMeta;
      touch?: boolean;
    }) => validateRequest(core, input),
    /**
     * Refuses (`fresh_auth_required`) a session whose last credential proof is
     * older than `session.freshAuthAge`. A session with pending actions (the
     * `pendingActions` `validateRequest` attached) answers `action_required`
     * first, unless `options.action` names one of them: pass it only on a
     * route that serves that action.
     */
    requireFreshAuth: (session: ValidatedSession<A>, options?: { readonly action?: string }) =>
      requireFreshAuth(core, settings, session, options),
    reauthenticate: (input: { session: StoredSession<A>; password: string; meta: RequestMeta }) =>
      reauthenticate(core, input),
    requestEmailVerification: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
      verification.requestEmailVerification(core, settings, input),
    /**
     * Mails a new code or link to an unverified account by its address, with
     * no session: after sign-up, or from a link that expired. Answers the
     * same for every address, so show one "check your mail" text.
     */
    resendEmailVerification: (input: { email: string; captchaToken?: string; meta: RequestMeta }) =>
      resendEmailVerification(core, settings, input),
    verifyEmailCode: (input: { session: StoredSession<A>; code: string; meta: RequestMeta }) =>
      verification.verifyEmailCode(core, settings, input),
    verifyEmailLink: (input: {
      token: string;
      session: StoredSession<A> | null;
      meta: RequestMeta;
    }) => verification.verifyEmailLink(core, settings, input),
    requestPasswordReset: (input: { email: string; captchaToken?: string; meta: RequestMeta }) =>
      requestPasswordReset(core, settings, input),
    verifyPasswordResetCode: (input: { email: string; code: string; meta: RequestMeta }) =>
      verifyPasswordResetCode(core, settings, input),
    /**
     * Checks a reset link (a ticket in code mode) without spending it, for a
     * reset page on load: the account, the expiry and whether `resetPassword`
     * will ask for a second factor. Counted on the `password-reset` door.
     */
    inspectPasswordReset: (input: { token: string; meta: RequestMeta }) =>
      inspectPasswordReset(core, settings, input),
    resetPassword: (input: {
      token: string;
      password: string;
      secondFactor?: string;
      meta: RequestMeta;
    }) => resetPassword(core, settings, input),
    /**
     * Voids the account's reset links, codes and tickets, and nothing else.
     * For a change your own code makes that must end a pending reset: an
     * email change you run yourself, an admin moving the account to a new
     * address, a support "secure this account" action. Never mails, is safe
     * to repeat, answers `{ revoked }` and writes `password.reset_revoked`
     * only when it removed a live one.
     */
    revokePasswordResets: (input: { userId: string; meta?: RequestMeta }) =>
      revokePasswordResets(core, input),
    changePassword: (input: {
      session: StoredSession<A>;
      currentPassword: string;
      newPassword: string;
      secondFactor?: string;
      meta: RequestMeta;
    }) => changePassword(core, input),
    /** Starts an email change: fresh authentication (and a step-up with a factor), then a code to the new address. */
    requestEmailChange: (input: emailChange.RequestEmailChangeInput<A>) =>
      emailChange.requestEmailChange(core, settings, input),
    /** Confirms an email change with the code, in a signed-in session of the same account. */
    confirmEmailChangeCode: (input: {
      session: StoredSession<A>;
      code: string;
      meta: RequestMeta;
    }) => emailChange.confirmEmailChangeCode(core, settings, input),
    /** Confirms an email change with the link, in a signed-in session of the same account. */
    confirmEmailChangeLink: (input: {
      token: string;
      session: StoredSession<A> | null;
      meta: RequestMeta;
    }) => emailChange.confirmEmailChangeLink(core, settings, input),
    /** Undoes an email change from the link mailed to the old address. No session needed. */
    revertEmailChange: (input: { token: string; meta: RequestMeta }) =>
      emailChange.revertEmailChange(core, settings, input),
    /**
     * Whether an address is held for an account whose email change away from
     * it can still be reverted. Every path of your app that creates a user or
     * gives one an address (invites, admin create, a first SSO login, imports)
     * must refuse a held address as it refuses a taken one.
     */
    isAddressHeld: (email: string) => isAddressHeld(core, email),
    /**
     * The address as the configured `email.normalize` policy spells it, or
     * null when the policy refuses it. Use it wherever your own code stores
     * or looks up an address, so it matches what the flows store.
     */
    normalizeEmail: (email: unknown) => core.normalizeEmail(email),
    /**
     * Whether an address may be introduced: the `email.normalize` policy
     * accepts it and `email.domainPolicy` lets its domain in. Ask it on every
     * path of your app that creates a user or gives one an address (admin
     * create, imports, your own SSO), as the flows do.
     */
    admitsEmail: (email: unknown) => core.parseNewEmail(email).ok,
    /**
     * Ends the lockout left by a revert that could not restore the address,
     * and voids the owner's revert link and the hold on the old address with
     * it. For support, once the account is on an address its owner controls.
     */
    clearEmailRevertLockout: (input: { userId: string; meta: RequestMeta }) =>
      clearEmailRevertLockout(core, input),
    /**
     * Admin tools for the login lockout. Admin-only routes: they answer for
     * any address, so a public route would reveal which addresses are locked.
     */
    lockout: {
      /** An address's (or an account's) lock state: temporary, permanent or none. */
      inspect: (target: LockTarget) => inspectLock(core, target),
      /**
       * Lifts every lock, the permanent tier included, and resets the backoff.
       * Returns the state it found; audits `account.lock_cleared` when it lifted one.
       */
      clear: (input: LockTarget & { meta: RequestMeta }) => clearLock(core, input),
    },
    /**
     * Closing accounts for now and opening them again. Admin-only: they trust
     * the caller. Needs a user store with the disabled state.
     */
    accounts: {
      /**
       * Closes the account and ends every credential it holds: sessions (and
       * device cookies), reset, verification and email change links and
       * codes, and what plugins hold (`onAccountDisabled`). Every flow then
       * refuses it. Safe to repeat; throws `AccountStepError` naming a failed
       * step, for the caller to call again.
       */
      disable: (input: DisableAccountInput) => disableAccount(core, input),
      /** Opens the account again. Restores nothing: the user signs in again. */
      enable: (input: EnableAccountInput) => enableAccount(core, input),
      /** For a support page: enabled, or disabled since when, why and by whom. */
      status: (userId: string) => accountStatus(core, userId),
      /**
       * Adds an action the user must finish before the app opens:
       * `change-password`, `verify-email`, or one of yours (`accept-terms`).
       * Sessions of the account are confined from their next request to the
       * routes marked for it (none is ended); every sign-in lists it in
       * `pendingActions`. Answers `{ result }`: `required`, `already`,
       * `missing`, `already_verified` (`verify-email` on a verified
       * address) or `no_password` (`change-password` on an account without
       * one). Needs a user store with the pending actions. Audits
       * `account.action_required`.
       */
      requireAction: (input: RequireActionInput) => requireAction(core, input),
      /**
       * Takes an action off, from your own route once the user did it (decide
       * from what your server recorded, never from a flag the client sent).
       * The built-in actions clear themselves: `change-password` when
       * `changePassword` succeeds, `verify-email` when the address is
       * verified. Answers `{ result }`: `cleared`, `already` or `missing`.
       * Audits `account.action_cleared`.
       */
      clearAction: (input: ClearActionInput) => clearAction(core, input),
      /** The account's pending actions, sorted; empty when none. */
      pendingActions: (userId: string) => listPendingActions(core, userId),
      /**
       * Erases the account now: its sessions, every link and code, what
       * plugins hold (`onAccountDeleted`), then the user row. Answers
       * `{ result }`: `deleted`, `missing`, or `last_admin` with the scopes
       * it would leave without an admin (nothing written). Needs the
       * disabled state and `deleteUser`. Throws `AccountStepError` naming a
       * failed step, for the caller to call again. Audits
       * `account.deletion_started` and `account.deleted`.
       */
      delete: (input: DeleteAccountInput) => deleteAccount(core, settings, input),
      /**
       * The user deletes their own account, from a fresh session with a
       * second-factor proof (`beforeSensitiveAction`, action
       * `account_delete`). Erased now, or with
       * `accounts.deletion.gracePeriod` closed now, the cancel link mailed
       * and the job scheduled. Answers `{ deleteAt }` (null when erased).
       */
      requestDeletion: (input: RequestDeletionInput<A>) => requestDeletion(core, settings, input),
      /**
       * For the page the cancel link opens: whether the link would cancel a
       * pending deletion, and when it is due. Spends nothing.
       */
      inspectDeletionCancel: (input: { token: string; meta: RequestMeta }) =>
        inspectDeletionCancel(core, input),
      /** Cancels a pending deletion with the mailed link, once (POST only). The user signs in again. */
      cancelDeletion: (input: { token: string; meta: RequestMeta }) => cancelDeletion(core, input),
      /**
       * The keyed hash of a user id that `account.deleted` carries as
       * `data.pseudonym`: write it in place of the user id when you
       * pseudonymise a deleted user's audit rows.
       */
      auditPseudonym: (userId: string) => auditPseudonym(core, userId),
      /**
       * Support exports what the auth layer holds for an account, as one
       * typed, versioned document (`AccountExport`) with no secret in it.
       * Admin-only: it trusts the caller, and has no rate limit, so
       * throttle the support route. Answers `{ result: 'exported', data }`
       * or `'missing'`. Audits `account.exported`.
       */
      exportData: (input: ExportDataInput) => exportAccountData(core, settings, input),
      /**
       * The user exports their own account, from a fresh session that
       * passes the `beforeSensitiveAction` hooks (action `account_export`:
       * with the two-factor plugin, a step-up or a code for a user with a
       * factor); a session whose account owes an action, or that the
       * two-factor enforcement confines to enrolling a factor, is refused.
       * Spends the per-user `account-export` door (3 per hour by default).
       * Answers the same document. Deliver it through a signed, short-lived
       * download.
       */
      exportOwnData: (input: ExportOwnDataInput<A>) => exportOwnData(core, settings, input),
    },
    /**
     * Support tools: another user's sessions, and a reset sent on their
     * behalf. Admin-only: they trust the caller, so run your own role check
     * first and never put them on a user-facing route. Each takes an `actor`
     * (your support user's id, or a named system actor) for its audit rows.
     */
    admin: {
      sessions: {
        /**
         * The user's live sessions, newest activity first, by public handle
         * (never a store key), in the shape `sessions.list` answers, with
         * `current` false. Audits `admin.sessions_listed`.
         */
        list: (input: AdminSessionsListInput) => adminListSessions(core, input),
        /**
         * Ends the user's session with this `handle`. Answers `{ revoked }`;
         * a handle that names none of the user's live sessions answers
         * `false`. Marks the session ended first, so a re-issue of it under
         * way deletes its replacement. Audits `session.revoked` (reason
         * `admin`).
         */
        revoke: (input: AdminSessionRevokeInput) => adminRevokeSession(core, input),
        /**
         * Ends every session of the user through the epoch fence, so a
         * sign-in racing it is fenced, and voids a pending email change.
         * Answers `{ revoked }`, the count the walk removed. Audits
         * `sessions.revoked` (reason `admin`).
         */
        revokeAll: (input: AdminSessionsRevokeAllInput) => adminRevokeAllSessions(core, input),
      },
      /**
       * Mails the account's own address a normal password reset. Never sets
       * or answers a password, a link or a code; applying it asks for the
       * second factor like any reset. Waits for `mailer.send` itself, so
       * `{ sent: true }` means it resolved, `mail_failed` that it threw and
       * `mail_timeout` that it did not settle within 30 seconds.
       * Answers `{ sent }`, with the `reason` when nothing was sent. Audits
       * `password.reset_requested`.
       */
      sendPasswordReset: (input: AdminPasswordResetInput) =>
        adminSendPasswordReset(core, settings, input),
    },
    sessions: {
      /** The caller's live sessions, newest activity first, each named by its public `handle`. */
      list: (session: StoredSession<A>) => listSessions(core, session),
      /**
       * Revokes the caller's session with this `handle` (from `list`) and
       * answers its store id (`sessionId`, the id `onSessionsRevoked` reports).
       * Another device's session needs fresh authentication unless
       * `session.requireFreshAuth.revokeSession` is false. A handle that names
       * no session of the caller, another user's included, answers `{ revoked: false }`.
       */
      revoke: (input: { session: StoredSession<A>; handle: string; meta: RequestMeta }) =>
        revokeSession(core, settings, input),
      /**
       * The public handle of a session id (`session.id`, or an id from
       * `onSessionsRevoked`), to match it against the handles `list` showed.
       */
      handle: (sessionId: string) => core.sessionHandle(sessionId),
      revokeOthers: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
        revokeOtherSessions(core, settings, input),
      revokeAll: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
        revokeAllSessions(core, input),
    },
    /**
     * Resolves once no background task (mail, audit writes off the response
     * path, detached reset jobs) is left running, tasks started while it waits
     * included. Never rejects. Await it on graceful shutdown. With `timeout`
     * it gives up after that long and logs what it left running, so a send
     * that never settles cannot hold shutdown forever.
     */
    flush: (options?: { readonly timeout?: Duration }) => background.flush(options),
    /** Entry points for your queue workers. */
    jobs: {
      processPasswordReset: (job: PasswordResetJob) => processPasswordReset(core, settings, job),
      /**
       * Finishes a deletion the user asked for, after its grace period:
       * `deleted`, `not_due` (run it again at `deleteAt`), `not_pending`
       * (cancelled), `missing` or `last_admin`.
       */
      processAccountDeletion: (job: AccountDeletionJob) =>
        processAccountDeletion(core, settings, job),
    },
    /** For plugins and advanced integrations: the same steps the core flows use. */
    context: core as PluginContext<U, A>,
  };

  const namespaced = namespacePluginFlows(plugins, flows, core);

  // For `checkProduction(auth)`: what the config says, kept off the enumerable keys.
  recordProductionFacts(flows, config);

  // For the helpers of `@noctcore/auth/testing`, which refuse an auth without it.
  if (testHelpersAllowed) recordTestHelpersAllowed(flows);

  return Object.assign(flows, namespaced) as typeof flows & PluginFlows<P>;
}

export type Auth<U extends AuthUser, A, P extends readonly AuthPlugin[] = []> = ReturnType<
  typeof createAuth<U, A, P>
>;
