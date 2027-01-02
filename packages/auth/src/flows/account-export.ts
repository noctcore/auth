/**
 * Exporting the auth data held for an account, for a data access request:
 * `auth.accounts.exportData` (support, by user id) and `exportOwnData` (the
 * owner, from a fresh session that passes the `beforeSensitiveAction`
 * hooks, the two-factor plugin's step-up among them). Both answer the
 * same typed, versioned document (`AccountExport`), read from every store
 * the library owns:
 *
 * - the user store: the address and its verification state, the pending
 *   actions;
 * - the session store: each live session by its public handle, with its
 *   dates, address and user agent;
 * - the lockout: whether the account is locked, and until when;
 * - the plugins, through their `accountExport` hooks (the same plugins that
 *   erase their rows in `onAccountDeleted`): the second factor, provider
 *   links, API keys, memberships and invitations;
 * - the audit sink, when it can read rows back (`AuditSink.forUser`).
 *
 * Secrets are left out by construction: every section is copied field by
 * field from the names the document type declares, whatever a store or a
 * hook hands over, so nothing else reaches the document.
 *
 * Nothing here decides who may ask: `exportData` trusts its caller (run your
 * own admin check first), and `exportOwnData` answers only the session's own
 * account. Deliver the file through a signed, short-lived download, never
 * inline in a response another page can read.
 *
 * Guide: Build, "Account deletion", "Access requests".
 */
import type { AuthCore } from '../core/auth-core';
import { firstRefusal } from '../core/hooks';
import {
  ACCOUNT_EXPORT_FORMAT,
  ACCOUNT_EXPORT_VERSION,
  type AccountExport,
  type AccountExportSections,
  type ExportedApiKey,
  type ExportedAudit,
  type ExportedAuditEvent,
  type ExportedInvitations,
  type ExportedLock,
  type ExportedMembership,
  type ExportedProviderAccount,
  type ExportedReceivedInvitation,
  type ExportedSentInvitation,
  type ExportedSession,
  type ExportedTrustedDevice,
  type ExportedTwoFactor,
} from '../ports/account-export';
import type { AuditRecord } from '../ports/audit';
import type { AuthUser, StoredSession } from '../ports/stores';
import { assertAdminText } from '../shared/admin-input';
import { AuthConfigError, fail, ok, type AuthFailure, type AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/** The action name the `beforeSensitiveAction` hooks see for an export the owner asks for. */
export const EXPORT_ACTION = 'account_export';

/**
 * The most audit rows one export reads: 10 000. An account with more gets
 * the newest ones and `audit.complete` false.
 */
export const ACCOUNT_EXPORT_AUDIT_LIMIT = 10_000;

/** How many audit rows one `forUser` call asks for. */
const AUDIT_PAGE_SIZE = 500;

export interface ExportDataInput {
  readonly userId: string;
  /** Who is exporting it (your support user's id), for the audit row. */
  readonly actor?: string;
  readonly meta?: RequestMeta;
}

/** What `auth.accounts.exportData` answers: the document, or `missing` for no live user. */
export type ExportDataResult =
  { readonly result: 'exported'; readonly data: AccountExport } | { readonly result: 'missing' };

export interface ExportOwnDataInput<A> {
  /** The user's session, as `validateRequest` returned it: read again from the store. */
  readonly session: StoredSession<A>;
  /** A second-factor code, for a user with a factor whose session holds no step-up. */
  readonly secondFactor?: string;
  readonly meta: RequestMeta;
}

/**
 * Support exports an account by its user id. An admin call: it trusts its
 * caller. Answers `{ result: 'exported', data }`, or `'missing'` when there
 * is no such live user (nothing read beyond the user row). Audits
 * `account.exported` (`data.via: 'support'`).
 */
export async function exportAccountData<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: ExportDataInput,
): Promise<ExportDataResult> {
  assertAdminText('accounts.exportData', 'userId', input.userId, true);
  assertAdminText('accounts.exportData', 'actor', input.actor, false);

  const { userId } = input;
  const user = await core.users.findById(userId);

  if (!user) return { result: 'missing' };

  const data = await collect(core, userId, user);

  await core.emit(
    {
      type: 'account.exported',
      userId,
      data: { via: 'support', ...(input.actor === undefined ? {} : { actor: input.actor }) },
    },
    input.meta,
  );

  return { result: 'exported', data };
}

/** A refusal of `exportOwnData`, with its audit row. */
async function exportRefused<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string | undefined,
  failure: AuthFailure,
  meta: RequestMeta,
): Promise<AuthFailure> {
  await core.emit(
    {
      type: 'account.export_refused',
      ...(userId === undefined ? {} : { userId }),
      reason: failure.reason,
    },
    meta,
  );

  return failure;
}

/**
 * The owner exports their own account. Needs a live session of an open
 * account that owes no action, whose last credential proof is within
 * `session.freshAuthAge`, and passes the `beforeSensitiveAction` hooks
 * (action `account_export`: the two-factor plugin demands its step-up or a
 * code for a user with a factor). A session whose user row is gone (a store
 * without the disabled state, a row removed outside the flows) gets the
 * document of an empty account: the same keys, nothing in them, and no
 * audit row (it names no account the store holds, and a row under an
 * erased id would undo a pseudonymised trail). Otherwise audits
 * `account.exported` (`data.via: 'self'`), or `account.export_refused`.
 */
export async function exportOwnData<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  input: ExportOwnDataInput<A>,
): Promise<AuthResult<AccountExport>> {
  const { meta } = input;
  const acting = await core.requireActingSession(input.session, { fresh: true });

  if (!acting.ok) return exportRefused(core, undefined, acting, meta);

  const live = acting.value;
  const found = await core.users.findById(live.userId);

  if (!found) return ok(await emptyExport(core, live.userId));

  // Frozen views, id and email pinned: no hook can point the proof at
  // another account or session.
  const user = core.readOnlyUser(found, 'account-export');

  if (!user.ok) return exportRefused(core, live.userId, user, meta);

  const session = core.readOnlySession(live, 'account-export');

  if (!session.ok) return exportRefused(core, live.userId, session, meta);

  const refusal = await firstRefusal(core.hooks.beforeSensitiveAction, {
    user: user.value,
    session: session.value,
    action: EXPORT_ACTION,
    secondFactor: input.secondFactor,
    meta,
  });

  if (refusal) return exportRefused(core, live.userId, fail(refusal.code, refusal.reason), meta);

  const data = await collect(core, live.userId, user.value);

  await core.emit({ type: 'account.exported', userId: live.userId, data: { via: 'self' } }, meta);

  return ok(data);
}

/** What the core reads for every account, with the plugins' sections not yet filled in. */
function frame<U extends AuthUser, A>(core: AuthCore<U, A>, userId: string): AccountExport {
  return {
    format: ACCOUNT_EXPORT_FORMAT,
    version: ACCOUNT_EXPORT_VERSION,
    exportedAt: core.clock.now(),
    userId,
    profile: { email: null, emailVerified: false },
    pendingActions: [],
    sessions: [],
    lock: { locked: false, permanent: false, until: null },
    twoFactor: null,
    providerAccounts: null,
    apiKeys: null,
    memberships: null,
    invitations: null,
    audit: null,
  };
}

/**
 * The document of an account the user store does not hold: the keys of an
 * empty account's, with nothing in them. The plugins' hooks run (with
 * `email` null) only to name the sections they answer; what they answer is
 * replaced by the section's empty value.
 */
async function emptyExport<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<AccountExport> {
  const answered = await pluginSections(core, userId, null);
  const empty: Record<string, unknown> = {};

  for (const name of Object.keys(answered) as SectionName[]) empty[name] = EMPTY_SECTIONS[name]();

  return {
    ...frame(core, userId),
    ...(empty as Partial<AccountExport>),
    audit: core.auditReader ? { events: [], complete: true } : null,
  };
}

/** Reads every store for the account and builds the document. */
async function collect<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  user: AuthUser,
): Promise<AccountExport> {
  const [active, pendingActions, lock, sections, audit] = await Promise.all([
    core.sessions.listActive(userId),
    core.pendingActions(userId),
    lockOf(core, userId),
    pluginSections(core, userId, user.email),
    auditOf(core, userId),
  ]);

  const sessions = active
    .sort((a, b) => b.lastActiveAt - a.lastActiveAt)
    .map((s): ExportedSession => ({
      handle: core.sessionHandle(s.id),
      createdAt: s.createdAt,
      lastActiveAt: s.lastActiveAt,
      expiresAt: s.expiresAt,
      ip: s.ip,
      userAgent: s.userAgent,
    }));

  return {
    ...frame(core, userId),
    profile: { email: user.email, emailVerified: user.emailVerified === true },
    pendingActions: [...pendingActions],
    sessions,
    lock,
    ...sections,
    audit,
  };
}

async function lockOf<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<ExportedLock> {
  const target = await core.resolveLockTarget({ userId });

  if (!target) return { locked: false, permanent: false, until: null };

  const state = await core.throttle.lockState(target.account, target.owner?.id);

  return {
    locked: state.locked,
    permanent: state.permanent,
    until: state.until === null ? null : state.until.getTime(),
  };
}

/** The plugins' sections, each copied field by field; a section answered twice throws. */
async function pluginSections<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
  email: string | null,
): Promise<Partial<AccountExport>> {
  const sections: Record<string, unknown> = {};

  for (const hook of core.hooks.accountExport) {
    const answer: unknown = await hook({ userId, email });

    if (answer === undefined || answer === null) continue;

    const part = record(answer, 'the answer');

    for (const name of Object.keys(part)) {
      // Own keys only: `toString` or `constructor` name no section.
      if (!Object.hasOwn(PROJECTIONS, name))
        throw new AuthConfigError(`accountExport: no section is named ${name}`);
      if (Object.hasOwn(sections, name))
        throw new AuthConfigError(`accountExport: two hooks answered the ${name} section`);

      const project = PROJECTIONS[name as SectionName] as Projection<unknown>;

      sections[name] = project(part[name], name);
    }
  }

  return sections;
}

/** The account's audit rows, newest first, up to `ACCOUNT_EXPORT_AUDIT_LIMIT`; null without a reader. */
async function auditOf<U extends AuthUser, A>(
  core: AuthCore<U, A>,
  userId: string,
): Promise<ExportedAudit | null> {
  const read = core.auditReader;

  if (!read) return null;

  const events: ExportedAuditEvent[] = [];
  let cursor: string | undefined;

  // At most one page per row allowed: a store whose cursor never ends stops here.
  for (let page = 0; page < ACCOUNT_EXPORT_AUDIT_LIMIT; page++) {
    const answer = await read({
      userId,
      limit: Math.min(AUDIT_PAGE_SIZE, ACCOUNT_EXPORT_AUDIT_LIMIT - events.length),
      ...(cursor === undefined ? {} : { cursor }),
    });

    // A row of another user never reaches this user's document.
    for (const row of answer.records) if (row.userId === userId) events.push(auditEvent(row));

    if (answer.next === null) return { events, complete: true };
    if (events.length >= ACCOUNT_EXPORT_AUDIT_LIMIT) break;

    cursor = answer.next;
  }

  return { events: events.slice(0, ACCOUNT_EXPORT_AUDIT_LIMIT), complete: false };
}

/** An audit row without its reason or data: those are support's, never the export's. */
function auditEvent(row: AuditRecord): ExportedAuditEvent {
  return {
    type: text(row.type, 'audit.type'),
    at: time(row.at, 'audit.at'),
    ip: typeof row.ip === 'string' ? row.ip : null,
    userAgent: typeof row.userAgent === 'string' ? row.userAgent : null,
  };
}

// The projections: each reads only the fields its type names, and checks
// each one, so a hook can neither add a field nor hand over one of the
// wrong type.

type Projection<T> = (value: unknown, path: string) => T;
type SectionName = keyof AccountExportSections;

function wrong(path: string, expected: string): never {
  throw new AuthConfigError(`accountExport: ${path} must be ${expected}`);
}

function record(value: unknown, path: string): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : wrong(path, 'an object');
}

function text(value: unknown, path: string): string {
  return typeof value === 'string' ? value : wrong(path, 'text');
}

function time(value: unknown, path: string): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : wrong(path, 'a number');
}

function flag(value: unknown, path: string): boolean {
  return typeof value === 'boolean' ? value : wrong(path, 'true or false');
}

function orNull<T>(read: Projection<T>): Projection<T | null> {
  return (value, path) => (value === null ? null : read(value, path));
}

function list<T>(item: Projection<T>): Projection<T[]> {
  return (value, path) =>
    Array.isArray(value)
      ? value.map((entry: unknown, index) => item(entry, `${path}[${index}]`))
      : wrong(path, 'a list');
}

/** An object of exactly these fields, each read by its projection. */
function shape<T extends object>(fields: {
  readonly [K in keyof T]-?: Projection<T[K]>;
}): Projection<T> {
  return (value, path) => {
    const source = record(value, path);
    const out: Record<string, unknown> = {};

    for (const [name, read] of Object.entries<Projection<unknown>>(fields))
      out[name] = read(source[name], `${path}.${name}`);

    return out as T;
  };
}

const trustedDevice = shape<ExportedTrustedDevice>({ createdAt: time, expiresAt: time });

const twoFactor = shape<ExportedTwoFactor>({
  enrolled: flag,
  method: (value, path) =>
    value === null || value === 'totp' ? value : wrong(path, 'totp or null'),
  createdAt: orNull(time),
  recoveryCodesLeft: time,
  trustedDevices: list(trustedDevice),
});

const providerAccount = shape<ExportedProviderAccount>({
  provider: text,
  subject: text,
  issuer: orNull(text),
  linkedAt: time,
  tokenState: shape({
    accessTokenKept: flag,
    refreshTokenKept: flag,
    accessTokenExpiresAt: orNull(time),
  }),
});

const apiKey = shape<ExportedApiKey>({
  prefix: text,
  name: text,
  createdAt: time,
  expiresAt: orNull(time),
  lastUsedAt: orNull(time),
});

const membership = shape<ExportedMembership>({ scope: text, role: text });

const invitations = shape<ExportedInvitations>({
  sent: list(
    shape<ExportedSentInvitation>({ scope: text, email: text, createdAt: time, expiresAt: time }),
  ),
  received: list(
    shape<ExportedReceivedInvitation>({
      scope: text,
      inviterId: text,
      createdAt: time,
      expiresAt: time,
    }),
  ),
});

const PROJECTIONS: {
  readonly [K in SectionName]-?: Projection<NonNullable<AccountExportSections[K]>>;
} = {
  twoFactor,
  providerAccounts: list(providerAccount),
  apiKeys: list(apiKey),
  memberships: list(membership),
  invitations,
};

/** Each section as an installed plugin that holds nothing for the account answers it, made anew. */
const EMPTY_SECTIONS: {
  readonly [K in SectionName]-?: () => NonNullable<AccountExportSections[K]>;
} = {
  twoFactor: () => ({
    enrolled: false,
    method: null,
    createdAt: null,
    recoveryCodesLeft: 0,
    trustedDevices: [],
  }),
  providerAccounts: () => [],
  apiKeys: () => [],
  memberships: () => [],
  invitations: () => ({ sent: [], received: [] }),
};
