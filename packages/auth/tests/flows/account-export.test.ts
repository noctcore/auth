// auth.accounts.exportData and exportOwnData: what each door reads, whom it
// answers, the sections each plugin answers through `accountExport`, the
// audit section read back from the sink, and the config errors a store or a
// hook that cannot answer raises.
import { describe, expect, it } from 'vitest';

import {
  ACCOUNT_EXPORT_AUDIT_LIMIT,
  ACCOUNT_EXPORT_FORMAT,
  ACCOUNT_EXPORT_VERSION,
  AuthConfigError,
  type AccountExport,
  type AuditPage,
  type AuditQuery,
  type AuditSink,
} from '../../src';
import { invitations } from '../../src/plugins/invitations';
import { membership } from '../../src/plugins/membership';
import { twoFactor } from '../../src/plugins/two-factor';
import { MAX_VIEW_DEPTH } from '../../src/shared/frozen';
import {
  MemoryInvitationStore,
  MemoryMembershipStore,
  MemoryTwoFactorStore,
} from '../../src/testing';
import { conforms } from '../attacks/export-walk';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { testCipher } from '../two-factor/setup';
import { EMAIL, exportApp, KEY_PREFIX, SCOPE } from './export-setup';
import { meta, PASSWORD, setup } from './setup';

const ACTOR = 'support-7';

// setup's overrides spread over its recording sink: undefined takes it away.
const NO_SINK = { audit: undefined } as unknown as Parameters<typeof setup>[0];

type App = Pick<ReturnType<typeof setup>, 'auth'>;

/** Plain data nested one level deeper than a frozen view copies. */
function tooDeep(): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  let level = root;

  for (let depth = 0; depth <= MAX_VIEW_DEPTH; depth++) {
    const next: Record<string, unknown> = {};

    level['next'] = next;
    level = next;
  }

  return root;
}

/** The support door's document; throws when it answered `missing`. */
async function exported(t: App, userId: string): Promise<AccountExport> {
  const answer = await t.auth.accounts.exportData({ userId, actor: ACTOR });

  if (answer.result !== 'exported') throw new Error('no such user');

  return answer.data;
}

/** The store with these methods gone, as a store written before they existed. */
function without<T extends object>(store: T, ...names: readonly string[]): T {
  for (const name of names) Object.assign(store, { [name]: undefined });

  return store;
}

describe('accounts.exportData', () => {
  it('answers every section for an account with every feature enrolled', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere({ pendingAction: true });
    const data = await exported(t, account.userId);
    const now = t.clock.now();

    expect(data).toMatchObject({
      format: ACCOUNT_EXPORT_FORMAT,
      version: ACCOUNT_EXPORT_VERSION,
      exportedAt: now,
      userId: account.userId,
      profile: { email: EMAIL, emailVerified: true },
      pendingActions: ['accept-terms'],
      lock: { locked: true, permanent: false },
      twoFactor: { enrolled: true, method: 'totp', recoveryCodesLeft: 10 },
      providerAccounts: [
        {
          provider: 'acme',
          subject: 'idp-subject-1',
          tokenState: { accessTokenKept: true, refreshTokenKept: true },
        },
      ],
      apiKeys: [{ name: 'CI deploy', lastUsedAt: null }],
      memberships: [{ scope: SCOPE, role: 'owner' }],
      invitations: {
        sent: [{ scope: SCOPE, email: 'grace@example.com' }],
        received: [{ scope: 'org_2', inviterId: 'someone-else' }],
      },
      audit: { complete: true },
    });

    expect(data.lock.until).toBeGreaterThan(now);
    expect(data.sessions).toHaveLength(2);
    expect(data.twoFactor?.trustedDevices).toHaveLength(1);
    expect(data.apiKeys?.[0]?.prefix).toMatch(new RegExp(`^${KEY_PREFIX}_[0-9a-f]{24}$`, 'u'));
    expect(data.audit?.events.map((e) => e.type)).toContain('account.locked');
  });

  it.skipIf(!hasLocalFilesAndSockets)(
    'answers a document of exactly the AccountExport type',
    // A compiler run takes seconds on a loaded machine.
    { timeout: 60_000 },
    async () => {
      // The compiler reads the type from disk: only where files can be read.
      const { EXPORT_TYPES, typeTree } = await import('../attacks/export-type-tree');
      const t = await exportApp();
      const account = await t.enrolledEverywhere({ pendingAction: true });
      const tree = typeTree(EXPORT_TYPES, 'AccountExport');
      const data = await exported(t, account.userId);

      expect(conforms(data, tree)).toBe(true);

      // The check is not vacuous: a field more fails it.
      expect(conforms({ ...data, extra: true }, tree)).toBe(false);
    },
  );

  it('lists the live sessions by handle, newest activity first, as support sees them', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    t.clock.advance(60_000);

    const second = await t.auth.login({
      email: 'ada@example.com',
      password: PASSWORD,
      meta: { ip: '198.51.100.9', userAgent: 'other browser' },
    });

    if (!second.ok || second.value.kind !== 'session') throw new Error('login failed');

    const listed = await t.auth.admin.sessions.list({ userId: session.userId, actor: ACTOR });
    const data = await exported(t, session.userId);

    expect(data.sessions).toEqual(listed.map(({ current: _current, ...rest }) => rest));
    expect(data.sessions.map((s) => s.ip)).toEqual(['198.51.100.9', '203.0.113.7']);
    expect(data.sessions[0]?.userAgent).toBe('other browser');
  });

  it('answers missing for no live user, and writes no audit row', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.stores.users.softDelete(session.userId);

    expect(await t.auth.accounts.exportData({ userId: session.userId })).toEqual({
      result: 'missing',
    });

    expect(await t.auth.accounts.exportData({ userId: 'no-such-user' })).toEqual({
      result: 'missing',
    });

    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('audits the export with via support and the actor, when named', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.accounts.exportData({ userId: session.userId, actor: ACTOR, meta: meta() });
    await t.auth.accounts.exportData({ userId: session.userId });

    expect(t.audit.events.filter((e) => e.type === 'account.exported')).toMatchObject([
      { userId: session.userId, data: { via: 'support', actor: ACTOR } },
      { userId: session.userId, data: { via: 'support' } },
    ]);

    expect(t.audit.events.at(-1)?.data).toEqual({ via: 'support' });
  });

  it('refuses a user id or an actor that is not text, before reading anything', async () => {
    const t = setup();

    await expect(t.auth.accounts.exportData({ userId: '' })).rejects.toThrow(AuthConfigError);

    await expect(
      t.auth.accounts.exportData({ userId: 'user_1', actor: 'a\u0000b' }),
    ).rejects.toThrow(AuthConfigError);

    await expect(t.auth.accounts.exportData({ userId: 7 as unknown as string })).rejects.toThrow(
      /accounts\.exportData/u,
    );
  });

  it('answers null for every plugin section without its plugin, and no audit without a reader', async () => {
    const t = setup({ audit: { emit: async () => {} } });
    const { session } = await t.signedInUser();

    expect(await exported(t, session.userId)).toMatchObject({
      pendingActions: [],
      lock: { locked: false, permanent: false, until: null },
      twoFactor: null,
      providerAccounts: null,
      apiKeys: null,
      memberships: null,
      invitations: null,
      audit: null,
    });

    const unaudited = setup(NO_SINK);
    const other = await unaudited.signedInUser();

    expect((await exported(unaudited, other.session.userId)).audit).toBeNull();
  });
});

describe('accounts.exportOwnData', () => {
  it('answers the same document for a fresh session, and audits it with via self', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const own = await t.auth.accounts.exportOwnData({ session, meta: meta() });

    expect(own.ok).toBe(true);

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'account.exported',
      userId: session.userId,
      data: { via: 'self' },
    });

    const support = await exported(t, session.userId);

    // The support export is one audit row newer; nothing else differs.
    expect(own.ok && { ...own.value, audit: null }).toEqual({ ...support, audit: null });
    expect(own.ok && own.value.audit?.events.length).toBe((support.audit?.events.length ?? 0) - 1);
  });

  it('refuses a stale session, a signed-out one and one of a closed account, each audited', async () => {
    const t = setup();
    const { session, token } = await t.signedInUser();

    t.clock.advance(10 * 60_000 + 1);

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'fresh_auth_required',
    });

    await t.auth.logout({ token, meta: meta() });

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
    });

    // The state written, the sessions not yet revoked: the state alone refuses.
    const closed = await t.signedInUser('grace@example.com');

    await t.stores.users.disableAccount(closed.session.userId, {
      disabledAt: t.clock.now(),
      reason: 'banned',
      actor: null,
    });

    expect(
      await t.auth.accounts.exportOwnData({ session: closed.session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    expect(
      t.audit.events.filter((e) => e.type === 'account.export_refused').map((e) => e.reason),
    ).toEqual(['stale_authentication', 'session_not_active', 'disabled_account']);

    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('refuses a session whose account owes an action', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requireAction({ userId: session.userId, action: 'accept-terms' });

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'action_required',
    });

    expect(t.audit.types()).not.toContain('account.exported');
  });

  it('asks a user with a factor for a step-up or a code, and a code passes', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere();

    // A password re-entry: a fresh session with no step-up in it.
    t.clock.advance(10 * 60_000 + 1);

    const fresh = await t.auth.reauthenticate({
      session: account.session,
      password: PASSWORD,
      meta: meta(),
    });

    if (!fresh.ok) throw new Error(fresh.reason);

    const { session } = fresh.value;

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'second_factor_required',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'account.export_refused',
      userId: account.userId,
    });

    const own = await t.auth.accounts.exportOwnData({
      session,
      secondFactor: t.codeFor(account.totpSecret),
      meta: meta(),
    });

    expect(own.ok && own.value.twoFactor?.enrolled).toBe(true);
  });

  it('refuses a user or a session it cannot hand to the hooks, with its audit row', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const user = await findById(id);

      return user && { ...user, profile: tooDeep() };
    };

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
    });

    t.stores.users.findById = findById;

    const get = t.stores.sessions.get.bind(t.stores.sessions);

    t.stores.sessions.get = async (id) => {
      const stored = await get(id);

      return stored && { ...stored, extra: tooDeep() };
    };

    expect(await t.auth.accounts.exportOwnData({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: expect.stringMatching(/^session_/u) as string,
    });

    expect(
      t.audit.events.filter((e) => e.type === 'account.export_refused').map((e) => e.userId),
    ).toEqual([session.userId, session.userId]);
  });

  it('answers the document of an empty account for a live session whose user row is gone', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere();
    const findById = t.stores.users.findById.bind(t.stores.users);

    // A row removed outside the flows, under a session the store still holds.
    t.stores.users.findById = async (id) => (id === account.userId ? null : findById(id));

    const own = await t.auth.accounts.exportOwnData({ session: account.session, meta: meta() });

    expect(own).toEqual({
      ok: true,
      value: {
        format: ACCOUNT_EXPORT_FORMAT,
        version: ACCOUNT_EXPORT_VERSION,
        exportedAt: t.clock.now(),
        userId: account.userId,
        profile: { email: null, emailVerified: false },
        pendingActions: [],
        sessions: [],
        lock: { locked: false, permanent: false, until: null },
        twoFactor: {
          enrolled: false,
          method: null,
          createdAt: null,
          recoveryCodesLeft: 0,
          trustedDevices: [],
        },
        providerAccounts: [],
        apiKeys: [],
        memberships: [],
        invitations: { sent: [], received: [] },
        audit: { events: [], complete: true },
      } satisfies AccountExport,
    });

    expect(t.audit.types()).not.toContain('account.exported');

    // Without a reader the empty document has no audit section either.
    const unaudited = setup(NO_SINK);
    const other = await unaudited.signedInUser();

    unaudited.stores.users.findById = async () => null;

    const bare = await unaudited.auth.accounts.exportOwnData({
      session: other.session,
      meta: meta(),
    });

    expect(bare.ok && bare.value.audit).toBeNull();
  });
});

describe('the plugin sections', () => {
  it('answers a pending factor as not enrolled, and no factor with no method', async () => {
    const store = new MemoryTwoFactorStore();

    const t = setup({
      plugins: [twoFactor({ store, cipher: testCipher().cipher, issuer: 'Acme' })],
    });

    const { session } = await t.signedInUser();

    expect((await exported(t, session.userId)).twoFactor).toEqual({
      enrolled: false,
      method: null,
      createdAt: null,
      recoveryCodesLeft: 0,
      trustedDevices: [],
    });

    await store.putPendingFactor({ userId: session.userId, secret: 'sealed', createdAt: 5 });

    expect((await exported(t, session.userId)).twoFactor).toMatchObject({
      enrolled: false,
      method: 'totp',
      createdAt: 5,
    });
  });

  it('answers a link without kept tokens, and a kept access token without a known expiry', async () => {
    const t = await exportApp();
    const { session } = await t.signedInUser();

    for (const [provider, accessToken, accessTokenExpiresAt] of [
      ['acme', null, 99],
      ['other', 'sealed', null],
    ] as const)
      await t.stores.providers.link({
        provider,
        subject: `sub-${provider}`,
        userId: session.userId,
        issuer: null,
        createdAt: 1,
        accessToken,
        refreshToken: null,
        accessTokenExpiresAt,
      });

    const links = (await exported(t, session.userId)).providerAccounts ?? [];

    expect([...links].sort((a, b) => a.provider.localeCompare(b.provider))).toEqual([
      {
        provider: 'acme',
        subject: 'sub-acme',
        issuer: null,
        linkedAt: 1,
        tokenState: { accessTokenKept: false, refreshTokenKept: false, accessTokenExpiresAt: null },
      },
      {
        provider: 'other',
        subject: 'sub-other',
        issuer: null,
        linkedAt: 1,
        tokenState: { accessTokenKept: true, refreshTokenKept: false, accessTokenExpiresAt: null },
      },
    ]);
  });

  it('answers no received invitations for an account without an address', async () => {
    const t = await exportApp();
    const { session } = await t.signedInUser();
    const seen: (string | null)[] = [];
    const listByEmail = t.stores.invitations.listByEmail.bind(t.stores.invitations);

    t.stores.invitations.listByEmail = async (email) => {
      seen.push(email);

      return listByEmail(email);
    };

    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const user = await findById(id);

      return user && { ...user, email: null as unknown as string };
    };

    expect((await exported(t, session.userId)).invitations).toEqual({ sent: [], received: [] });
    expect(seen).toEqual([]);
  });

  it('throws AuthConfigError for a plugin store that cannot list what it holds', async () => {
    const invitationOptions = {
      authorize: () => true,
      onAccept: () => {},
      url: (token: string) => `https://app.example/invite#${token}`,
    };

    const inviteMessage =
      'invitations: exporting an account needs an invitation store with listByInviter and listByEmail';

    const cases = [
      [
        twoFactor({
          store: without(new MemoryTwoFactorStore(), 'listTrustedDevices'),
          cipher: testCipher().cipher,
          issuer: 'Acme',
        }),
        'twoFactor: exporting an account needs a two-factor store with listTrustedDevices',
      ],
      [
        membership({
          store: without(new MemoryMembershipStore(), 'listByUser'),
          adminRoles: ['owner'],
        }),
        'membership: exporting an account needs a membership store with listByUser',
      ],
      [
        invitations({
          store: without(new MemoryInvitationStore(), 'listByInviter'),
          ...invitationOptions,
        }),
        inviteMessage,
      ],
      [
        invitations({
          store: without(new MemoryInvitationStore(), 'listByEmail'),
          ...invitationOptions,
        }),
        inviteMessage,
      ],
    ] as const;

    for (const [plugin, message] of cases) {
      const t = setup({ plugins: [plugin] });
      const { session } = await t.signedInUser();

      await expect(t.auth.accounts.exportData({ userId: session.userId })).rejects.toThrow(
        new AuthConfigError(message),
      );
    }
  });
});

describe('sections from a hook of the app', () => {
  const section = {
    enrolled: true,
    method: 'totp',
    createdAt: 1,
    recoveryCodesLeft: 2,
    trustedDevices: [{ createdAt: 3, expiresAt: 4 }],
  } as const;

  it('copies only the fields each type names, and skips a hook that answers nothing', async () => {
    const t = setup({
      hooks: {
        accountExport: [
          () => undefined,
          () => ({
            twoFactor: {
              ...section,
              secret: 'JBSWY3DPEHPK3PXP',
              trustedDevices: [{ createdAt: 3, expiresAt: 4, hash: 'c'.repeat(64) }],
            } as unknown as typeof section,
            memberships: [{ scope: 's', role: 'r', token: 'x' } as { scope: string; role: string }],
          }),
        ],
      },
    });

    const { session } = await t.signedInUser();
    const data = await exported(t, session.userId);

    expect(data.twoFactor).toEqual(section);
    expect(data.memberships).toEqual([{ scope: 's', role: 'r' }]);
  });

  it('throws for a section of no name, answered twice, or with a field of the wrong type', async () => {
    const answers: readonly (readonly [unknown, string])[] = [
      ['not an object', 'accountExport: the answer must be an object'],
      [{ keys: [] }, 'accountExport: no section is named keys'],
      [{ toString: [] }, 'accountExport: no section is named toString'],
      [
        { twoFactor: { ...section, enrolled: 'yes' } },
        'accountExport: twoFactor.enrolled must be true or false',
      ],
      [
        { twoFactor: { ...section, method: 'sms' } },
        'accountExport: twoFactor.method must be totp or null',
      ],
      [
        { twoFactor: { ...section, createdAt: Number.NaN } },
        'accountExport: twoFactor.createdAt must be a number',
      ],
      [
        { twoFactor: { ...section, trustedDevices: {} } },
        'accountExport: twoFactor.trustedDevices must be a list',
      ],
      [{ twoFactor: [] }, 'accountExport: twoFactor must be an object'],
      [
        { memberships: [{ scope: 1, role: 'r' }] },
        'accountExport: memberships[0].scope must be text',
      ],
    ];

    for (const [answer, message] of answers) {
      const t = setup({ hooks: { accountExport: () => answer as never } });
      const { session } = await t.signedInUser();

      await expect(t.auth.accounts.exportData({ userId: session.userId })).rejects.toThrow(
        new AuthConfigError(message),
      );
    }

    const twice = setup({
      hooks: { accountExport: [() => ({ memberships: [] }), () => ({ memberships: [] })] },
    });

    const { session } = await twice.signedInUser();

    await expect(twice.auth.accounts.exportData({ userId: session.userId })).rejects.toThrow(
      new AuthConfigError('accountExport: two hooks answered the memberships section'),
    );
  });

  it('gives each hook the user id and the address', async () => {
    const seen: unknown[] = [];
    const t = setup({ hooks: { accountExport: (context) => void seen.push(context) } });
    const { session } = await t.signedInUser();

    await exported(t, session.userId);

    expect(seen).toEqual([{ userId: session.userId, email: 'ada@example.com' }]);
  });
});

describe('the audit section', () => {
  /** A sink whose `forUser` is `read`, recording each query. */
  function sink(read: (query: AuditQuery) => Promise<AuditPage>) {
    const queries: AuditQuery[] = [];

    const audit: AuditSink = {
      emit: async () => {},
      forUser: async (query) => {
        queries.push(query);

        return read(query);
      },
    };

    return { audit, queries };
  }

  it('walks every page of the recording sink, newest first, with the request data when asked', async () => {
    const t = setup({ accounts: { export: { auditRequestMeta: 'all' } } });
    const { session } = await t.signedInUser();

    await t.signedInUser('grace@example.com');

    for (let n = 0; n < 600; n++)
      await t.audit.emit({ type: 'login.failure', userId: session.userId, reason: 'x' }, undefined);

    const own = t.audit.events.filter((e) => e.userId === session.userId);
    const events = (await exported(t, session.userId)).audit?.events ?? [];

    expect(own.length).toBeGreaterThan(600);
    expect(events).toHaveLength(own.length);
    expect(events.map((e) => e.type)).toEqual(own.map((e) => e.type).reverse());

    expect(events[0]).toEqual({
      type: 'login.failure',
      at: t.clock.now(),
      ip: null,
      userAgent: null,
    });

    expect(events.at(-1)).toMatchObject({ ip: '203.0.113.7', userAgent: 'vitest' });
  });

  it('drops a row of another user a sink answers, and never a reason, data or address by default', async () => {
    const { audit } = sink(async ({ userId }) => ({
      records: [
        { type: 'login.success', userId: 'someone-else', at: 1 },
        {
          type: 'login.failure',
          userId,
          at: 2,
          reason: 'wrong_password',
          data: { n: 1 },
          ip: '192.0.2.1',
        },
      ],
      next: null,
    }));

    const t = setup({ audit });
    const { session } = await t.signedInUser();

    expect((await exported(t, session.userId)).audit).toEqual({
      events: [{ type: 'login.failure', at: 2, ip: null, userAgent: null }],
      complete: true,
    });
  });

  it('stops at the limit, and after one page per row allowed for a cursor that never ends', async () => {
    const full = sink(async ({ userId, limit, cursor }) => ({
      records: Array.from({ length: limit + 1 }, (_, i) => ({
        type: 'login.success' as const,
        userId,
        at: i,
      })),
      next: String(Number(cursor ?? 0) + 1),
    }));

    const t = setup({ audit: full.audit });
    const { session } = await t.signedInUser();
    const audit = (await exported(t, session.userId)).audit;

    expect(audit?.complete).toBe(false);
    expect(audit?.events).toHaveLength(ACCOUNT_EXPORT_AUDIT_LIMIT);
    expect(full.queries[0]).toEqual({ userId: session.userId, limit: 500 });
    expect(full.queries[1]).toEqual({ userId: session.userId, limit: 500, cursor: '1' });
    // 19 pages of 501 rows each: the 20th asks only for the 481 still allowed.
    expect(full.queries).toHaveLength(20);
    expect(full.queries.at(-1)).toMatchObject({ limit: 481 });

    const endless = sink(async () => ({ records: [], next: 'again' }));
    const e = setup({ audit: endless.audit });
    const other = await e.signedInUser();

    expect((await exported(e, other.session.userId)).audit).toEqual({
      events: [],
      complete: false,
    });

    expect(endless.queries).toHaveLength(ACCOUNT_EXPORT_AUDIT_LIMIT);
  });

  it('throws for a row whose type or time is not of its type', async () => {
    for (const [row, message] of [
      [{ type: 5, at: 1 }, 'accountExport: audit.type must be text'],
      [{ type: 'login.success', at: 'now' }, 'accountExport: audit.at must be a number'],
    ] as const) {
      const { audit } = sink(async ({ userId }) => ({
        records: [{ ...row, userId } as never],
        next: null,
      }));

      const t = setup({ audit });
      const { session } = await t.signedInUser();

      await expect(t.auth.accounts.exportData({ userId: session.userId })).rejects.toThrow(
        new AuthConfigError(message),
      );
    }
  });
});
