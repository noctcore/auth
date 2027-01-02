// What bounds an account export: the request data an audit row keeps
// (`accounts.export.auditRequestMeta`), the per-user `account-export` door on
// the owner's export, the audit section cut to its limit for a sink that
// answers more than it was asked for, and no `account.exported` row for an
// export an erasure overtook.
import { describe, expect, it } from 'vitest';

import {
  ACCOUNT_EXPORT_AUDIT_LIMIT,
  AuthConfigError,
  type AccountExport,
  type AuditPage,
  type AuditQuery,
  type AuditSink,
} from '../../src';
import { DELETION_REASON } from '../../src/core/hooks';
import { exportApp } from './export-setup';
import { meta, PASSWORD, setup } from './setup';

const ACTOR = 'support-7';
const ATTACKER_IP = '198.51.100.66';
const SUPPORT_IP = '192.0.2.200';

type App = Pick<ReturnType<typeof setup>, 'auth'>;

/** The support door's document; throws when it answered `missing`. */
async function exported(t: App, userId: string): Promise<AccountExport> {
  const answer = await t.auth.accounts.exportData({ userId, actor: ACTOR, meta: meta(SUPPORT_IP) });

  if (answer.result !== 'exported') throw new Error('no such user');

  return answer.data;
}

/**
 * An account whose audit rows carry other people's addresses: an attacker's
 * failed sign-in and a support agent's listing of its sessions.
 */
async function accountWithOthersRows(t: ReturnType<typeof setup>) {
  const { session } = await t.signedInUser();

  await t.auth.login({
    email: 'ada@example.com',
    password: 'not the password',
    meta: meta(ATTACKER_IP),
  });

  await t.auth.admin.sessions.list({
    userId: session.userId,
    actor: ACTOR,
    meta: meta(SUPPORT_IP),
  });

  const addresses = t.audit.events
    .filter((e) => e.userId === session.userId)
    .map((e) => e.meta?.ip);

  // The rows do carry them: the export is what must not hand them over.
  expect(addresses).toContain(ATTACKER_IP);
  expect(addresses).toContain(SUPPORT_IP);

  return session;
}

describe('the request data on the audit rows', () => {
  it('keeps only the type and time of each row by default', async () => {
    const t = setup();
    const session = await accountWithOthersRows(t);
    const events = (await exported(t, session.userId)).audit?.events ?? [];

    expect(events.length).toBeGreaterThan(3);
    expect(events.filter((e) => e.ip !== null || e.userAgent !== null)).toEqual([]);

    const own = await t.auth.accounts.exportOwnData({ session, meta: meta() });

    expect(
      own.ok && own.value.audit?.events.every((e) => e.ip === null && e.userAgent === null),
    ).toBe(true);
  });

  it("keeps each row's address and user agent with auditRequestMeta 'all', other people's too", async () => {
    const t = setup({ accounts: { export: { auditRequestMeta: 'all' } } });
    const session = await accountWithOthersRows(t);
    const events = (await exported(t, session.userId)).audit?.events ?? [];

    expect(events.map((e) => e.ip)).toEqual(expect.arrayContaining([ATTACKER_IP, SUPPORT_IP]));
    expect(events.map((e) => e.userAgent)).toContain('vitest');
  });

  it("refuses a value that is not 'none' or 'all'", () => {
    expect(() => setup({ accounts: { export: { auditRequestMeta: 'some' as never } } })).toThrow(
      new AuthConfigError("accounts.export.auditRequestMeta must be 'none' or 'all'"),
    );

    expect(() => setup({ accounts: { export: { auditRequestMeta: 'none' } } })).not.toThrow();
  });
});

describe('the account-export door', () => {
  it('lets the owner export 3 times an hour, then answers rate_limited', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    for (let n = 0; n < 3; n++)
      expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
        ok: true,
      });

    const spent = await t.auth.accounts.exportOwnData({ session, meta: meta() });

    expect(spent).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:account-export',
    });

    expect(!spent.ok && spent.retryAfterSeconds).toBeGreaterThan(0);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'rate_limit.exceeded',
      reason: 'account-export',
    });

    expect(t.audit.types().filter((type) => type === 'account.exported')).toHaveLength(3);

    // The window passes, and the owner, signed in again, can export again.
    t.clock.advance(60 * 60_000);

    const login = await t.auth.login({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const again = await t.auth.accounts.exportOwnData({
      session: login.value.session.session as typeof session,
      meta: meta(),
    });

    expect(again).toMatchObject({ ok: true });
  });

  it('is spent only once every proof passed, and per user', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const other = await t.signedInUser('grace@example.com');

    // Refused before the door: a stale session spends nothing.
    t.clock.advance(10 * 60_000 + 1);

    for (let n = 0; n < 5; n++)
      expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
        code: 'fresh_auth_required',
      });

    expect(t.audit.types()).not.toContain('rate_limit.exceeded');

    const stale = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    if (!stale.ok) throw new Error(stale.reason);

    const fresh = stale.value.session;

    for (let n = 0; n < 3; n++)
      await t.auth.accounts.exportOwnData({ session: fresh, meta: meta() });

    expect(await t.auth.accounts.exportOwnData({ session: fresh, meta: meta() })).toMatchObject({
      code: 'rate_limited',
    });

    // Another user's budget is their own.
    const otherFresh = await t.auth.reauthenticate({
      session: other.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!otherFresh.ok) throw new Error(otherFresh.reason);

    expect(
      await t.auth.accounts.exportOwnData({ session: otherFresh.value.session, meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('is not spent by a fresh session that lacks the second factor', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere();

    // Fresh by the password alone, after the step-up expired.
    t.clock.advance(10 * 60_000 + 1);

    const fresh = await t.auth.reauthenticate({
      session: account.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!fresh.ok) throw new Error(fresh.reason);

    const { session } = fresh.value;

    for (let n = 0; n < 5; n++)
      expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
        code: 'second_factor_required',
      });

    expect(
      await t.auth.accounts.exportOwnData({
        session,
        secondFactor: t.codeFor(account.totpSecret),
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    expect(t.audit.types()).not.toContain('rate_limit.exceeded');
  });

  it('takes its rule from throttle.doors, and spends it for the empty document too', async () => {
    const t = setup({ throttle: { doors: { 'account-export': { limit: 1, window: '1h' } } } });
    const { session } = await t.signedInUser();

    // A row removed outside the flows: the empty document spends the door as well.
    t.stores.users.findById = async () => null;

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'rate_limited',
    });
  });

  it('leaves the support door unlimited: the app throttles that route', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    for (let n = 0; n < 5; n++) await exported(t, session.userId);

    expect(t.audit.types()).not.toContain('rate_limit.exceeded');
  });
});

describe('the audit section against a sink that ignores the limit', () => {
  /** A sink whose one page answers `count` rows of the user, whatever the limit. */
  function oversized(count: number): AuditSink {
    return {
      emit: async () => {},
      forUser: async ({ userId }: AuditQuery): Promise<AuditPage> => ({
        records: Array.from({ length: count }, (_, i) => ({
          type: 'login.success' as const,
          userId,
          at: count - i,
        })),
        next: null,
      }),
    };
  }

  it('cuts the rows to the limit, newest first, and says the section is not complete', async () => {
    const t = setup({ audit: oversized(ACCOUNT_EXPORT_AUDIT_LIMIT + 1) });
    const { session } = await t.signedInUser();
    const audit = (await exported(t, session.userId)).audit;

    expect(audit?.complete).toBe(false);
    expect(audit?.events).toHaveLength(ACCOUNT_EXPORT_AUDIT_LIMIT);
    expect(audit?.events[0]?.at).toBe(ACCOUNT_EXPORT_AUDIT_LIMIT + 1);
  });

  it('stops at the limit for a sink that answers what it is asked and holds more', async () => {
    const queries: AuditQuery[] = [];

    const t = setup({
      audit: {
        emit: async () => {},
        forUser: async (query: AuditQuery): Promise<AuditPage> => {
          queries.push(query);

          return {
            records: Array.from({ length: query.limit }, () => ({
              type: 'login.success' as const,
              userId: query.userId,
              at: 1,
            })),
            next: String(queries.length),
          };
        },
      },
    });

    const { session } = await t.signedInUser();
    const audit = (await exported(t, session.userId)).audit;

    expect(audit?.complete).toBe(false);
    expect(audit?.events).toHaveLength(ACCOUNT_EXPORT_AUDIT_LIMIT);
    // Twenty pages of 500 rows, and no page asked for after the limit.
    expect(queries).toHaveLength(20);
  });

  it('calls a last page of exactly the limit complete', async () => {
    const t = setup({ audit: oversized(ACCOUNT_EXPORT_AUDIT_LIMIT) });
    const { session } = await t.signedInUser();
    const audit = (await exported(t, session.userId)).audit;

    expect(audit?.complete).toBe(true);
    expect(audit?.events).toHaveLength(ACCOUNT_EXPORT_AUDIT_LIMIT);
  });
});

/**
 * An app whose `accountExport` hook runs `during` once, in the middle of the
 * first export: an erasure or a close racing it.
 */
function racedApp(during: (t: ReturnType<typeof setup>, userId: string) => Promise<unknown>) {
  const race: { app?: ReturnType<typeof setup>; armed: boolean } = { armed: true };

  const t = setup({
    hooks: {
      accountExport: async ({ userId }) => {
        if (!race.armed || !race.app) return;

        race.armed = false;
        await during(race.app, userId);
      },
    },
  });

  race.app = t;

  return t;
}

/** Writes a closed state with `reason` on the account, as the deletion flows and `disable` do. */
const close = (reason: string) => (t: ReturnType<typeof setup>, userId: string) =>
  t.stores.users.disableAccount(userId, { disabledAt: t.clock.now(), reason, actor: ACTOR });

describe('an export an erasure overtakes', () => {
  it('writes no account.exported row once the erasure took the user row', async () => {
    const t = racedApp((app, userId) => app.auth.accounts.delete({ userId, actor: 'support-8' }));
    const { session } = await t.signedInUser();
    const answer = await t.auth.accounts.exportData({ userId: session.userId, actor: ACTOR });

    expect(answer.result).toBe('exported');
    expect(t.audit.types()).toContain('account.deleted');
    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('writes none while an erasure is under way, for either door', async () => {
    const t = racedApp(close(DELETION_REASON));
    const { session } = await t.signedInUser();

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: true,
    });

    expect((await t.auth.accounts.exportData({ userId: session.userId })).result).toBe('exported');
    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('still writes the row for a closed account that is not being erased', async () => {
    const t = racedApp(close('fraud_hold'));
    const { session } = await t.signedInUser();

    await exported(t, session.userId);

    expect(t.audit.types()).toContain('account.exported');
  });

  it('writes the row on a user store without the disabled state, which no erasure runs on', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    t.stores.users.findDisabled = undefined as never;

    await exported(t, session.userId);

    expect(t.audit.types()).toContain('account.exported');
  });
});
