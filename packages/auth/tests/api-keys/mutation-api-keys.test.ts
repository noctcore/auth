/* eslint-disable @typescript-eslint/no-unsafe-assignment -- asymmetric matchers are typed any */
// Pins what the main API key tests leave loose: the exact audit rows, log
// details, grant payloads, window boundaries and refusal codes.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { apiKeys, NON_EXPIRING_OPT_IN, type ApiKeysOptions } from '../../src/plugins/api-keys';
import { secretMatches } from '../../src/plugins/api-keys/runtime';
import { Throttle } from '../../src/throttle/throttle';
import { manualClock, MemoryApiKeyStore, memoryStores } from '../../src/testing';
import { apiKeyApp, bearer, meta, PREFIX, SCOPES, type ApiKeyApp } from './setup';

afterEach(() => {
  vi.restoreAllMocks();
});

type Owner = Awaited<ReturnType<ApiKeyApp['user']>>;

const base = (overrides: Partial<ApiKeysOptions> = {}): ApiKeysOptions => ({
  store: new MemoryApiKeyStore(),
  prefix: PREFIX,
  scopes: SCOPES,
  permits: () => true,
  isActive: 'no-disabled-accounts',
  ...overrides,
});

const input = (owner: Owner, extra: object = {}) => ({
  session: owner.session,
  name: 'CI',
  scopes: [] as string[],
  expiresIn: '1d' as const,
  meta: meta(),
  ...extra,
});

/** A grant the plugin never issued itself, with whatever payload the test needs. */
async function forgeGrant(t: ApiKeyApp, owner: Owner, data: Record<string, string> = {}) {
  const id = 'a'.repeat(24);

  const { token } = await t.auth.context.tokens.issueLink(
    `api-key-grant:${id}`,
    owner.userId,
    600_000,
    {
      name: 'CI',
      scopes: 'repo:read',
      ttl: '86400000',
      session: owner.session.id,
      ...data,
    },
  );

  return `${id}.${token}`;
}

const redeem = (t: ApiKeyApp, grant: unknown) =>
  t.auth.apiKeys.createFromGrant({ grant: grant as string, meta: meta() });

describe('api keys: grant issue and redeem', () => {
  it('records the grant and hands back its key as it will be listed', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    const grant = await t.auth.apiKeys.authorizeCreation(
      input(owner, { scopes: ['repo:read', 'repo:write'] }),
    );

    if (!grant.ok) throw new Error('authorize failed');

    const [id] = grant.value.grant.split('.');

    expect(grant.value.key).toEqual({
      id,
      name: 'CI',
      scopes: ['repo:read', 'repo:write'],
    });

    expect(t.audit.events.find((e) => e.type === 'api_key.grant_issued')).toMatchObject({
      userId: owner.userId,
      data: { key: id, scopes: 'repo:read repo:write' },
    });

    const created = await redeem(t, grant.value.grant);

    expect(created).toMatchObject({
      ok: true,
      value: { key: { id, scopes: ['repo:read', 'repo:write'] } },
    });

    expect(t.audit.events.find((e) => e.type === 'api_key.created')).toMatchObject({
      userId: owner.userId,
      data: { key: id, scopes: 'repo:read repo:write' },
    });
  });

  it('keeps the grant in the api-key-grant purpose of the one-time tokens', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const grant = await t.auth.apiKeys.authorizeCreation(input(owner));

    if (!grant.ok) throw new Error('authorize failed');

    const [id, token] = grant.value.grant.split('.');

    expect(
      await t.auth.context.tokens.redeemLink(`api-key-grant:${id}`, token as string),
    ).toMatchObject({ status: 'valid' });
  });

  it('refuses a grant that only looks like one, or has anything in front of it', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const grant = await t.auth.apiKeys.authorizeCreation(input(owner));

    if (!grant.ok) throw new Error('authorize failed');

    const real = grant.value.grant;
    const refused = { ok: false, code: 'invalid_token', reason: 'grant_unknown' };

    expect(await redeem(t, { toString: () => real })).toMatchObject(refused);
    expect(await redeem(t, `zz${real}`)).toMatchObject(refused);
    expect(await redeem(t, 7)).toMatchObject(refused);

    expect(await redeem(t, real)).toMatchObject({ ok: true });
  });

  it('checks the grant again when it is redeemed: scopes, permission and expiry', async () => {
    const t = apiKeyApp({ plugin: { permits: () => true, maxTtl: '30d' } });
    const owner = await t.user();

    expect(await redeem(t, await forgeGrant(t, owner, { scopes: 'nonsense' }))).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'scope_not_permitted',
    });

    expect(
      await redeem(t, await forgeGrant(t, owner, { ttl: String(30 * 86_400_000 + 1) })),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'invalid_expiry' });

    expect(await redeem(t, await forgeGrant(t, owner, { ttl: 'never' }))).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'invalid_expiry',
    });

    expect(
      await redeem(t, await forgeGrant(t, owner, { ttl: String(30 * 86_400_000) })),
    ).toMatchObject({ ok: true });
  });

  it('refuses a grant whose scope the owner may no longer use, with code forbidden', async () => {
    const t = apiKeyApp();
    const owner = await t.user('member');
    const grant = await forgeGrant(t, owner, { scopes: 'admin' });

    expect(await redeem(t, grant)).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'scope_not_permitted',
    });
  });

  it('refuses a grant at redeem when the owner is already at the cap, storing nothing', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 1 } });
    const owner = await t.user();
    const grant = await t.auth.apiKeys.authorizeCreation(input(owner));

    if (!grant.ok) throw new Error('authorize failed');

    await t.key(owner);

    const create = vi.spyOn(t.store, 'create');

    expect(await redeem(t, grant.value.grant)).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'too_many_keys',
    });

    expect(create).not.toHaveBeenCalled();
  });
});

describe('api keys: create checks', () => {
  it('stores nothing for an owner already at the cap, and the cap is the count itself', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 2 } });
    const owner = await t.user();

    await t.key(owner);
    await t.key(owner);

    const create = vi.spyOn(t.store, 'create');

    expect(await t.auth.apiKeys.create(input(owner))).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'too_many_keys',
    });

    expect(create).not.toHaveBeenCalled();
  });

  it('accepts a name of 100 characters and an expiry equal to maxTtl', async () => {
    const t = apiKeyApp({ plugin: { maxTtl: '30d' } });
    const owner = await t.user();

    expect(
      await t.auth.apiKeys.create(input(owner, { name: 'x'.repeat(100), expiresIn: '30d' })),
    ).toMatchObject({ ok: true });

    expect(await t.auth.apiKeys.create(input(owner, { expiresIn: '31d' }))).toMatchObject({
      ok: false,
      reason: 'invalid_expiry',
    });
  });

  it('answers a full step-up window with a retry time, and audits the window once when it fills', async () => {
    const t = apiKeyApp({
      plugin: { perUser: { limit: 3, window: '1h' } },
      overrides: {
        hooks: {
          beforeSensitiveAction: [
            () => ({ refuse: true as const, code: 'invalid_second_factor' as const, reason: 'no' }),
          ],
        },
      },
    });

    const owner = await t.user();
    const rows = () => t.audit.events.filter((e) => e.reason === 'api-key-step-up');

    await t.auth.apiKeys.create(input(owner));
    await t.auth.apiKeys.create(input(owner));
    expect(rows()).toHaveLength(0);

    await t.auth.apiKeys.create(input(owner));
    expect(rows()).toHaveLength(1);
    expect(rows()[0]).toMatchObject({ type: 'rate_limit.exceeded' });

    const full = await t.auth.apiKeys.create(input(owner));

    expect(full).toMatchObject({ ok: false, code: 'rate_limited' });
    expect((full as { retryAfterSeconds?: number }).retryAfterSeconds).toBeGreaterThan(0);
  });

  it('audits the create window as a rate_limit.exceeded row with a retry time', async () => {
    const t = apiKeyApp({ plugin: { perUser: { limit: 1, window: '1h' } } });
    const owner = await t.user();
    const hit = vi.spyOn(t.auth.context.throttle, 'hit');

    await t.key(owner);

    expect(hit).toHaveBeenCalledWith(`api-key-user:${owner.userId}`, { limit: 1, window: '1h' });

    const limited = await t.auth.apiKeys.create(input(owner));

    expect((limited as { retryAfterSeconds?: number }).retryAfterSeconds).toBeGreaterThan(0);

    expect(t.audit.events.find((e) => e.reason === 'api-key-user')).toMatchObject({
      type: 'rate_limit.exceeded',
    });
  });

  it('logs which check of the app threw, for the owner and the permission', async () => {
    const owner = apiKeyApp({
      plugin: {
        isActive: () => {
          throw new Error('directory down');
        },
      },
    });

    await owner.auth.apiKeys.create(input(await owner.user()));

    expect(owner.lines).toContainEqual(
      expect.objectContaining({
        message: 'API key check failed',
        details: expect.objectContaining({ check: 'owner', error: expect.anything() }),
      }),
    );

    const permission = apiKeyApp({
      plugin: {
        permits: () => {
          throw new Error('directory down');
        },
      },
    });

    await permission.auth.apiKeys.create(input(await permission.user(), { scopes: ['repo:read'] }));

    expect(permission.lines).toContainEqual(
      expect.objectContaining({
        message: 'API key check failed',
        details: expect.objectContaining({ check: 'permission', error: expect.anything() }),
      }),
    );
  });

  it('logs the context and reason of a view that could not be frozen', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const user = await t.auth.context.users.findById(owner.userId);
    let deep: Record<string, unknown> = {};

    for (let i = 0; i < 80; i++) deep = { inner: deep };

    vi.spyOn(t.auth.context.users, 'findById').mockResolvedValueOnce({
      ...user,
      extra: deep,
    } as never);

    await t.auth.apiKeys.create(input(owner));

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        details: { context: 'api-key-create', reason: 'user_too_deep' },
      }),
    );
  });

  it('logs the user, the key and the error when a refused key cannot be deleted', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 1 } });
    const owner = await t.user();
    const create = t.store.create.bind(t.store);

    t.store.create = async (key) => {
      await create({ ...key, id: `${key.id}x`, name: 'parallel' });

      return create(key);
    };

    vi.spyOn(t.store, 'revoke').mockRejectedValue(new Error('store down'));

    await expect(t.auth.apiKeys.create(input(owner))).rejects.toThrow('store down');

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        message: 'apiKeys: a refused key was not deleted; revoke it',
        details: expect.objectContaining({
          userId: owner.userId,
          key: expect.stringMatching(/^[0-9a-f]{24}$/u),
          error: expect.anything(),
        }),
      }),
    );
  });
});

describe('api keys: second-factor standing', () => {
  const standing = (...states: (string | undefined)[]) =>
    apiKeyApp({
      overrides: {
        hooks: {
          sessionStanding: states.map(
            (state) => () => (state === undefined ? {} : { twoFactor: { state } }),
          ) as never,
        },
      },
    });

  it('keeps the strictest state across several standing hooks', async () => {
    const strict = standing('grace', 'enrollment-only');

    expect(await strict.auth.apiKeys.create(input(await strict.user()))).toMatchObject({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_only',
    });

    const first = standing('enrollment-only', 'grace');

    expect(await first.auth.apiKeys.create(input(await first.user()))).toMatchObject({
      reason: 'enrollment_only',
    });
  });

  it('keeps a grace state that a later hook says nothing about', async () => {
    const t = standing('grace', undefined);

    expect(await t.auth.apiKeys.create(input(await t.user()))).toMatchObject({
      ok: false,
      code: 'two_factor_enrollment_required',
      reason: 'enrollment_pending',
    });
  });

  it('lets a key through when no hook reports a state', async () => {
    const t = standing(undefined, 'something-else');

    expect(await t.auth.apiKeys.create(input(await t.user()))).toMatchObject({ ok: true });
  });
});

describe('api keys: verify details', () => {
  it('counts a malformed header against the address and writes its own audit row', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 2, window: '5m' } } });
    const ip = '198.51.100.70';

    const send = (authorization: unknown) =>
      t.auth.apiKeys.verify({ headers: { authorization } as never, meta: meta(ip) });

    expect(await send('Basic abc')).toMatchObject({ reason: 'invalid_api_key' });
    expect(await send(['Bearer a', 'Bearer b'])).toMatchObject({ reason: 'invalid_api_key' });

    const rows = t.audit.events.filter((e) => e.type === 'api_key.verify_failed');

    expect(rows).toHaveLength(2);

    for (const row of rows) expect(row).toMatchObject({ reason: 'invalid_api_key' });

    for (const row of rows) expect(row).not.toHaveProperty('data');

    for (const row of rows) expect(Object.keys(row)).not.toContain('userId');

    expect(await send('Basic abc')).toMatchObject({ ok: false, code: 'rate_limited' });
    expect(t.audit.events.filter((e) => e.reason === 'api-key-ip')).toHaveLength(1);
  });

  it('answers a Headers-like source that returns undefined as no key at all', async () => {
    const t = apiKeyApp();

    expect(
      await t.auth.apiKeys.verify({ headers: { get: () => undefined } as never, meta: meta() }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'api_key_missing' });
  });

  it('refuses anything after the key in the header', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    expect(
      await t.auth.apiKeys.verify({
        headers: { authorization: `Bearer ${token} extra` },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('audits an unknown key and a wrong secret with their cause', async () => {
    const t = apiKeyApp();
    const { token, key } = await t.key(await t.user());

    await t.verify(`${PREFIX}_${key.id}_${'0'.repeat(64)}`);
    await t.verify(`${PREFIX}_${'b'.repeat(24)}_${'0'.repeat(64)}`);

    const rows = t.audit.events.filter((e) => e.type === 'api_key.verify_failed');

    expect(rows).toHaveLength(2);

    expect(rows[0]).toMatchObject({
      reason: 'invalid_api_key',
      data: { key: key.id, cause: 'wrong_secret' },
    });

    expect(rows[1]).toMatchObject({
      reason: 'invalid_api_key',
      data: { key: 'b'.repeat(24), cause: 'unknown_key' },
    });

    expect(JSON.stringify(rows)).not.toContain(token.split('_')[2]);
  });

  it('gives a full address window a retry time and one audit row when it fills', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 2, window: '5m' } } });
    const ip = '198.51.100.71';

    await t.verify('junk', ip);
    expect(t.audit.events.filter((e) => e.reason === 'api-key-ip')).toHaveLength(0);

    await t.verify('junk', ip);

    expect(t.audit.events.filter((e) => e.reason === 'api-key-ip')).toEqual([
      expect.objectContaining({ type: 'rate_limit.exceeded' }),
    ]);

    const full = await t.verify('junk', ip);

    expect(full).toMatchObject({ ok: false, code: 'rate_limited' });
    expect((full as { retryAfterSeconds?: number }).retryAfterSeconds).toBeGreaterThan(0);
  });

  it('audits the key window once when it fills, with the row type', async () => {
    const t = apiKeyApp({ plugin: { perKey: { limit: 2, window: '15m' } } });
    const { key } = await t.key(await t.user());
    const bad = `${PREFIX}_${key.id}_${'0'.repeat(64)}`;

    await t.verify(bad);
    expect(t.audit.events.filter((e) => e.reason === 'api-key-key')).toHaveLength(0);

    await t.verify(bad);
    await t.verify(bad);
    await t.verify(bad);

    expect(t.audit.events.filter((e) => e.reason === 'api-key-key')).toEqual([
      expect.objectContaining({ type: 'rate_limit.exceeded' }),
    ]);
  });

  it('verifies a key that never expires, and passes it through requireScope', async () => {
    const t = apiKeyApp({ plugin: { allowNonExpiring: NON_EXPIRING_OPT_IN } });
    const { token } = await t.key(await t.user(), { expiresIn: 'never' });

    t.clock.advance(400 * 86_400_000);

    const verified = await t.verify(token);

    expect(verified).toMatchObject({ ok: true, value: { expiresAt: null } });

    if (!verified.ok) throw new Error('verify failed');

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:read')).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('logs which check threw while verifying and in requireScope', async () => {
    let broken = false;

    const t = apiKeyApp({
      plugin: {
        isActive: () => {
          if (broken) throw new Error('down');

          return true;
        },
        permits: () => {
          if (broken) throw new Error('down');

          return true;
        },
      },
    });

    const { token } = await t.key(await t.user());
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    broken = true;

    expect(await t.verify(token)).toMatchObject({ ok: false });

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        message: 'API key check failed',
        details: expect.objectContaining({ check: 'owner' }),
      }),
    );

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:read')).toMatchObject({
      ok: false,
    });

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        message: 'API key check failed',
        details: expect.objectContaining({ check: 'permission' }),
      }),
    );
  });

  it('lists the last use as a date once the key was used', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.verify(token);

    const listed = await t.auth.apiKeys.list({ session: owner.session, meta: meta() });

    expect(listed.ok && listed.value[0]?.lastUsedAt).toEqual(new Date(t.clock.now()));
  });
});

describe('api keys: keys outside the header', () => {
  const key = async (t: ApiKeyApp) => (await t.key(await t.user())).token;

  it('records a stray id as claimed and a whole stray key as exposed, with the row type', async () => {
    const t = apiKeyApp();
    const token = await key(t);
    const [, id] = token.split('_');

    await t.auth.apiKeys.verify({ headers: {}, url: `/repos?k=${PREFIX}_${id}_`, meta: meta() });

    await t.auth.apiKeys.verify({
      headers: {},
      url: `/repos?k=${token}`,
      meta: meta('198.51.100.80'),
    });

    const rows = t.audit.events.filter((e) => e.reason === 'key_in_query');

    expect(rows).toEqual([
      expect.objectContaining({ type: 'api_key.refused', data: { claimedKey: id } }),
      expect.objectContaining({ type: 'api_key.refused', data: { key: id, verified: true } }),
    ]);

    expect(
      t.lines.filter((l) => l.message.startsWith('API key sent outside')).map((l) => l.details),
    ).toEqual([
      { where: 'query', claimedKey: id },
      { where: 'query', key: id, verified: true },
    ]);
  });

  it('finds a key in a query that is not valid percent-encoding', async () => {
    const t = apiKeyApp();
    const token = await key(t);

    expect(
      await t.auth.apiKeys.verify({
        headers: bearer(token),
        url: `/repos?x=%E0%A4%A&k=${token}`,
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'invalid_token', reason: 'key_in_query' });
  });

  it('does not join the pieces of a query split by a question mark', async () => {
    const t = apiKeyApp();
    const token = await key(t);
    const [, id, secret] = token.split('_');
    const split = `${PREFIX}_${id?.slice(0, 12)}?${id?.slice(12)}_${secret}`;

    expect(
      await t.auth.apiKeys.verify({
        headers: bearer(token),
        url: `/repos?${split}`,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });

  it('finds a key in the path and in a cookie, with the place in the reason', async () => {
    const t = apiKeyApp();
    const token = await key(t);

    expect(
      await t.auth.apiKeys.verify({ headers: {}, url: `/keys/${token}/x`, meta: meta() }),
    ).toMatchObject({ reason: 'key_in_path' });

    expect(
      await t.auth.apiKeys.verify({
        headers: { cookie: `a=${token}` },
        meta: meta(),
      }),
    ).toMatchObject({ reason: 'key_in_cookie' });
  });

  it('answers a full stray window with the refusal and counts the stray key once', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 1, window: '5m' } } });
    const token = await key(t);
    const ip = '198.51.100.81';
    const send = () => t.auth.apiKeys.verify({ headers: {}, url: `/x?k=${token}`, meta: meta(ip) });

    await send();
    await send();

    expect(t.audit.events.filter((e) => e.reason === 'key_in_query')).toHaveLength(1);

    expect(t.audit.events.filter((e) => e.reason === 'api-key-stray')).toEqual([
      expect.objectContaining({ type: 'rate_limit.exceeded' }),
    ]);
  });
});

describe('api keys: revoke and audit rows', () => {
  it('writes no revoke row for a key that was not revoked, and asks the store only for a string id', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const revoke = vi.spyOn(t.store, 'revoke');

    expect(
      await t.auth.apiKeys.revoke({ session: owner.session, id: 'f'.repeat(24), meta: meta() }),
    ).toEqual({ ok: true, value: { revoked: false } });

    expect(
      await t.auth.apiKeys.revoke({ session: owner.session, id: 5 as never, meta: meta() }),
    ).toEqual({ ok: true, value: { revoked: false } });

    // Text a database could not hold: a NUL, a lone surrogate.
    for (const id of ['f'.repeat(23) + '\u0000', 'f'.repeat(23) + '\uD800'])
      expect(await t.auth.apiKeys.revoke({ session: owner.session, id, meta: meta() })).toEqual({
        ok: true,
        value: { revoked: false },
      });

    expect(revoke).toHaveBeenCalledTimes(1);
    expect(t.audit.events.filter((e) => e.type === 'api_key.revoked')).toHaveLength(0);
  });

  it('records a revoke with its key and count of one', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { key } = await t.key(owner);

    await t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() });

    expect(t.audit.events.find((e) => e.type === 'api_key.revoked')).toMatchObject({
      userId: owner.userId,
      data: { key: key.id, count: 1 },
    });
  });

  it('records a revoke of every key with its count, and the reason only when one is given', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['revoke-all'] } });
    const owner = await t.user();

    await t.key(owner);
    await t.key(owner);
    await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() });

    await t.key(owner);
    await t.auth.sessions.revokeAll({ session: owner.session, meta: meta() });

    const rows = t.audit.events.filter((e) => e.type === 'api_key.revoked');

    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ data: { count: 2 } });
    expect(Object.keys(rows[0] ?? {})).not.toContain('reason');
    expect(rows[1]).toMatchObject({ reason: 'sessions_revoke-all', data: { count: 1 } });
  });

  it('writes no refusal row of its own and no userId for a refusal with no owner', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    await t.auth.context.revokeAllSessions(owner.userId, 'password-reset');
    await t.auth.apiKeys.list({ session: owner.session, meta: meta() });

    const row = t.audit.events.find((e) => e.reason === 'session_not_active');

    expect(row).toMatchObject({ type: 'api_key.refused' });
    expect(Object.keys(row ?? {})).not.toContain('userId');
  });

  it('records a leaked key only when the store revoked it', async () => {
    const t = apiKeyApp();
    const { token, key } = await t.key(await t.user());

    vi.spyOn(t.store, 'revoke').mockResolvedValueOnce(false);

    expect(await t.auth.apiKeys.revokeLeaked({ token, meta: meta() })).toEqual({
      revoked: false,
    });

    expect(t.audit.events.filter((e) => e.type === 'api_key.revoked')).toHaveLength(0);

    expect(await t.auth.apiKeys.revokeLeaked({ token, meta: meta() })).toEqual({ revoked: true });

    expect(t.audit.events.find((e) => e.type === 'api_key.revoked')).toMatchObject({
      reason: 'leaked',
      data: { key: key.id, count: 1 },
    });
  });

  it('logs the user, the reason and the error when the store fails twice with the sessions', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['locked-permanently'] } });
    const owner = await t.user();

    vi.spyOn(t.store, 'revokeAll').mockRejectedValue(new Error('store down'));
    await t.auth.context.revokeAllSessions(owner.userId, 'locked-permanently');

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        message: 'apiKeys: keys not revoked with the sessions; run revokeAllForUser',
        details: expect.objectContaining({
          userId: owner.userId,
          reason: 'locked-permanently',
          error: expect.anything(),
        }),
      }),
    );

    expect(t.lines.filter((l) => l.level === 'error')).toHaveLength(1);
  });
});

describe('api keys: startup', () => {
  it('stays quiet about non-expiring keys unless they are allowed', () => {
    const t = apiKeyApp();

    expect(t.lines.map((l) => l.message)).not.toContain(
      'apiKeys: allowNonExpiring is on, so a key created without an expiry stays valid until revoked',
    );
  });

  it('lists every unknown revokeWithSessions reason, separated by a comma and a space', () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['alpha', 'beta'] } });

    expect(t.lines).toContainEqual(
      expect.objectContaining({
        message: 'apiKeys: revokeWithSessions names reasons no built-in flow sends',
        details: { reasons: 'alpha, beta' },
      }),
    );
  });

  it('recognises the built-in two-factor and membership revocation reasons without warning', () => {
    const t = apiKeyApp({
      plugin: {
        revokeWithSessions: [
          'two-factor-enabled',
          'two-factor-reset',
          'two-factor-standing',
          'membership-changed',
        ],
      },
    });

    expect(
      t.lines.filter(
        (l) => l.message === 'apiKeys: revokeWithSessions names reasons no built-in flow sends',
      ),
    ).toHaveLength(0);
  });

  it('names the setting in the message of a duration it cannot read', () => {
    expect(() => apiKeys(base({ lastUsedInterval: 'soon' as never }))).toThrow(
      'apiKeys: lastUsedInterval must be a duration',
    );

    expect(() => apiKeys(base({ grantTtl: 'soon' as never }))).toThrow(
      'apiKeys: grantTtl must be a duration',
    );

    expect(() => apiKeys(base({ perUser: { limit: 1, window: 'soon' as never } }))).toThrow(
      'apiKeys: perUser.window must be a duration',
    );
  });

  it('accepts a grantTtl of exactly 15 minutes, and refuses a prefix that is only text-like', () => {
    expect(() => apiKeys(base({ grantTtl: '15m' }))).not.toThrow();

    expect(() => apiKeys(base({ prefix: { toString: () => 'acme' } as never }))).toThrow(
      'apiKeys: prefix must be',
    );
  });

  it('refuses a scope with a space, or one over 64 characters', () => {
    expect(() => apiKeys(base({ scopes: ['repo read'] }))).toThrow('apiKeys: scope "repo read"');
    expect(() => apiKeys(base({ scopes: ['a'.repeat(65)] }))).toThrow('apiKeys: scope');
    expect(() => apiKeys(base({ scopes: ['a'.repeat(64)] }))).not.toThrow();
  });
});

describe('api keys: the secret compare', () => {
  it('never matches a missing key, even for the secret the dummy digest stands for', () => {
    expect(secretMatches('', null)).toBe(false);
  });
});

describe('api keys: the failure window of one key id', () => {
  it('stops counting wrong secrets for an id once its window is full', async () => {
    const t = apiKeyApp({ plugin: { perKey: { limit: 1, window: '1h' } } });
    const { token } = await t.key(await t.user());
    const [prefix, id] = token.split('_') as [string, string];
    const wrong = `${prefix}_${id}_${'0'.repeat(64)}`;
    const hit = vi.spyOn(Throttle.prototype, 'hit');

    try {
      for (const ip of ['203.0.113.1', '203.0.113.2', '203.0.113.3'])
        await t.auth.apiKeys.verify({ headers: bearer(wrong), meta: meta(ip) });

      const counted = hit.mock.calls.filter(([key]) => String(key).startsWith('api-key-key:'));

      expect(counted).toHaveLength(1);
    } finally {
      hit.mockRestore();
    }
  });
});

describe('api keys: first use stamps lastUsedAt', () => {
  it('writes lastUsedAt on first verify even when the clock is within one lastUsedInterval of the epoch', async () => {
    const clock = manualClock(1_000);

    const t = apiKeyApp({
      plugin: { lastUsedInterval: '1h' },
      overrides: { clock, stores: memoryStores(clock) } as never,
    });

    const owner = await t.user();
    const { token } = await t.key(owner);

    expect(await t.auth.apiKeys.verify({ headers: bearer(token), meta: meta() })).toMatchObject({
      ok: true,
    });

    const listed = await t.auth.apiKeys.list({ session: owner.session, meta: meta() });

    expect(listed.ok && listed.value[0]?.lastUsedAt).toEqual(new Date(1_000));
  });
});

describe('api keys: skipped store lookups', () => {
  it('makes no key store lookup when a stray key in the URL carries no secret', async () => {
    const t = apiKeyApp();
    const { key } = await t.key(await t.user());
    const find = vi.spyOn(t.store, 'find');

    const refused = await t.auth.apiKeys.verify({
      headers: {},
      url: `/items?k=${PREFIX}_${key.id}_`,
      meta: meta(),
    });

    expect(refused).toMatchObject({ ok: false, code: 'invalid_token', reason: 'key_in_query' });
    expect(find).not.toHaveBeenCalled();
  });

  it('makes no session store lookup when a redeemed grant carries no session id', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const id = 'b'.repeat(24);

    const { token } = await t.auth.context.tokens.issueLink(
      `api-key-grant:${id}`,
      owner.userId,
      600_000,
      {
        name: 'CI',
        scopes: 'repo:read',
        ttl: '86400000',
      },
    );

    const get = vi.spyOn(t.stores.sessions, 'get');
    const refused = await redeem(t, `${id}.${token}`);

    expect(refused).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'grant_session_ended',
    });

    expect(get).not.toHaveBeenCalled();
  });
});
