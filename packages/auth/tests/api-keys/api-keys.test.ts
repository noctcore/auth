import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import { createAuth } from '../../src';
import { apiKeys, NON_EXPIRING_OPT_IN, type ApiKeysOptions } from '../../src/plugins/api-keys';
import { KNOWN_REASONS } from '../../src/plugins/api-keys/options';
import { MemoryApiKeyStore } from '../../src/testing';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { apiKeyApp, bearer, meta, PREFIX, SCOPES } from './setup';
import { PACKAGE_DIR } from '../attacks/package-dir';

const SRC = join(PACKAGE_DIR, 'src');

const base = (overrides: Partial<ApiKeysOptions> = {}): ApiKeysOptions => ({
  store: new MemoryApiKeyStore(),
  prefix: PREFIX,
  scopes: SCOPES,
  permits: () => true,
  isActive: 'no-disabled-accounts',
  ...overrides,
});

describe('api keys: startup checks', () => {
  it.each([
    [{ store: undefined as never }, 'apiKeys: store is required'],
    [{ prefix: 'A' }, 'apiKeys: prefix must be 2 to 12 lowercase letters and digits'],
    [{ prefix: '1abc' }, 'apiKeys: prefix must be'],
    [{ prefix: 'abcdefghijklm' }, 'apiKeys: prefix must be'],
    [{ prefix: 7 as never }, 'apiKeys: prefix must be'],
    [{ permits: undefined as never }, 'apiKeys: permits is required'],
    [{ isActive: 'yes' as never }, 'apiKeys: isActive is required'],
    [
      { isActive: undefined as never },
      "apiKeys: isActive is required: your check for a disabled account, or 'no-disabled-accounts'",
    ],
    [{ scopes: [] }, 'apiKeys: scopes must list at least one scope'],
    [{ scopes: 'repo:read' as never }, 'apiKeys: scopes must be a list'],
    [{ scopes: undefined as never }, 'apiKeys: scopes must list at least one scope'],
    [{ scopes: ['Repo'] }, 'apiKeys: scope "Repo" must be 1 to 64'],
    [{ scopes: [''] }, 'apiKeys: scope "" must be'],
    [{ scopes: ['a', 'a'] }, 'apiKeys: scope "a" is listed twice'],
    [{ maxTtl: 0 }, 'apiKeys: maxTtl must be positive'],
    [{ maxTtl: '1 year' as never }, 'apiKeys: maxTtl must be a duration'],
    [{ allowNonExpiring: true as never }, "apiKeys: allowNonExpiring must be 'keys-never-expire'"],
    [{ revokeWithSessions: 'revoke-all' as never }, 'apiKeys: revokeWithSessions must be a list'],
    [{ lastUsedInterval: 0 }, 'apiKeys: lastUsedInterval must be positive'],
    [{ maxPerUser: 0 }, 'apiKeys: maxPerUser must be a whole number of at least 1'],
    [{ grantTtl: 0 }, 'apiKeys: grantTtl must be positive and at most 15 minutes'],
    [{ grantTtl: '16m' }, 'apiKeys: grantTtl must be positive and at most 15 minutes'],
    [{ perIp: { limit: 0, window: '1m' } }, 'apiKeys: perIp.limit must be a positive integer'],
    [{ perKey: { limit: 1.5, window: '1m' } }, 'apiKeys: perKey.limit must be a positive integer'],
    [{ perUser: { limit: 1, window: 0 } }, 'apiKeys: perUser.window must be positive'],
  ] as const)('refuses %o', (overrides, message) => {
    expect(() => apiKeys(base(overrides as Partial<ApiKeysOptions>))).toThrow(message);
  });

  it('refuses a second createAuth with one plugin instance', () => {
    const plugin = apiKeys(base());
    const t = apiKeyApp();

    const config = {
      allowTestHelpers: true,
      stores: t.stores,
      password: { hasher: { hash: async () => 'h', verify: async () => false } },
      secret: 'test-secret-that-is-at-least-32-bytes-long',
      urls: { resetPassword: (x: string) => `https://a.example/#${x}` },
      mailer: { send: async () => undefined },
      plugins: [plugin],
    };

    createAuth(config as never);

    expect(() => createAuth(config as never)).toThrow(
      'apiKeys: one plugin instance per createAuth',
    );
  });

  it('warns at startup while non-expiring keys are allowed', () => {
    const t = apiKeyApp({ plugin: { allowNonExpiring: NON_EXPIRING_OPT_IN } });

    expect(t.lines.map((l) => l.message)).toContain(
      'apiKeys: allowNonExpiring is on, so a key created without an expiry stays valid until revoked',
    );
  });
});

describe('api keys: allowedScopes', () => {
  it('lists the allowlist, read only, and ignores later changes to the options list', () => {
    const scopes = ['repo:read', 'repo:write'];
    const { auth } = apiKeyApp({ plugin: { scopes } });

    scopes.push('admin');

    expect(auth.apiKeys.allowedScopes).toEqual(['repo:read', 'repo:write']);
    expect(Object.isFrozen(auth.apiKeys.allowedScopes)).toBe(true);
  });
});

describe('api keys: create', () => {
  it('returns the key once, in the documented format, and stores only its hash', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const created = await t.key(owner, { scopes: ['repo:read', 'repo:read', 'repo:write'] });

    expect(created.token).toMatch(/^acme_[0-9a-f]{24}_[0-9a-f]{64}$/u);

    expect(created.key).toMatchObject({
      prefix: `acme_${created.key.id}`,
      name: 'CI deploy',
      scopes: ['repo:read', 'repo:write'],
      lastUsedAt: null,
    });

    expect(created.key.expiresAt?.getTime()).toBe(t.clock.now() + 30 * 86_400_000);

    const stored = await t.store.find(created.key.id);
    const secret = created.token.split('_')[2] ?? '';

    expect(JSON.stringify(stored)).not.toContain(secret);
    expect(t.audit.types()).toContain('api_key.created');
  });

  it('accepts a key that never expires only with the loud opt-in', async () => {
    const off = apiKeyApp();

    expect(
      await off.auth.apiKeys.create({
        session: (await off.user()).session,
        name: 'forever',
        scopes: [],
        expiresIn: 'never',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'invalid_expiry' });

    const on = apiKeyApp({ plugin: { allowNonExpiring: NON_EXPIRING_OPT_IN } });
    const created = await on.key(await on.user(), { expiresIn: 'never' });

    expect(created.key.expiresAt).toBeNull();

    expect(on.audit.events.find((e) => e.type === 'api_key.created')?.data).toMatchObject({
      expiresAt: 'never',
    });
  });

  // Not in the table below: a lone surrogate in a test title is not text either,
  // and the workerd pool cannot send it to the runner.
  it('refuses a name with a lone surrogate', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    for (const name of ['CI \uD800', '\uDC00CI'])
      expect(
        await t.auth.apiKeys.create({
          session: owner.session,
          name,
          scopes: ['repo:read'],
          expiresIn: '1d',
          meta: meta(),
        }),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'invalid_name' });
  });

  it.each([
    [{ expiresIn: '366d' }, 'invalid_expiry'],
    [{ expiresIn: 0 }, 'invalid_expiry'],
    [{ expiresIn: 'soon' }, 'invalid_expiry'],
    [{ name: '' }, 'invalid_name'],
    [{ name: '   ' }, 'invalid_name'],
    [{ name: 'x'.repeat(101) }, 'invalid_name'],
    [{ name: 'line\nbreak' }, 'invalid_name'],
    [{ name: 42 }, 'invalid_name'],
    [{ scopes: 'repo:read' }, 'invalid_scopes'],
    [{ scopes: [1] }, 'invalid_scopes'],
  ])('refuses %o', async (input, reason) => {
    const t = apiKeyApp();
    const owner = await t.user();

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: ['repo:read'],
        expiresIn: '1d',
        meta: meta(),
        ...(input as object),
      }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason });
  });

  // Not in the `it.each` table above: a lone surrogate in a test title cannot cross a worker's websocket.
  it('refuses a name with a lone surrogate, whichever half is left', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    for (const name of ['deploy \uD83D', '\uDE00 deploy'])
      expect(
        await t.auth.apiKeys.create({
          session: owner.session,
          name,
          scopes: ['repo:read'],
          expiresIn: '1d',
          meta: meta(),
        }),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'invalid_name' });
  });

  it('accepts a name with an emoji, a valid surrogate pair, and stores it as typed', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const created = await t.key(owner, { name: 'deploy \u{1F600}' });

    expect(created.key.name).toBe('deploy \u{1F600}');
    expect((await t.store.find(created.key.id))?.name).toBe('deploy \u{1F600}');
  });

  it('caps the keys one user holds, and the keys one user creates per window', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 2, perUser: { limit: 3, window: '1h' } } });
    const owner = await t.user();

    await t.key(owner);
    await t.key(owner);

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'third',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'too_many_keys' });

    const limited = await t.auth.apiKeys.create({
      session: owner.session,
      name: 'fourth',
      scopes: [],
      expiresIn: '1d',
      meta: meta(),
    });

    expect(limited).toMatchObject({ ok: false, code: 'rate_limited' });
    expect(t.audit.events.filter((e) => e.reason === 'api-key-user')).toHaveLength(1);

    await t.auth.apiKeys.create({
      session: owner.session,
      name: 'fifth',
      scopes: [],
      expiresIn: '1d',
      meta: meta(),
    });

    expect(t.audit.events.filter((e) => e.reason === 'api-key-user')).toHaveLength(1);
  });

  it('refuses when the store already holds the drawn id', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    vi.spyOn(t.store, 'create').mockResolvedValueOnce(false);

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'key_id_taken' });
  });

  it('refuses an owner the user store no longer finds, or the app calls inactive', async () => {
    const t = apiKeyApp({ plugin: { isActive: ({ id }) => id !== inactive } });
    let inactive = '';
    const owner = await t.user();

    inactive = owner.userId;

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ code: 'forbidden', reason: 'owner_inactive' });

    vi.spyOn(t.stores.users, 'findById').mockResolvedValueOnce(null);

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ code: 'forbidden', reason: 'owner_missing' });
  });

  it('refuses when the permission check throws, and logs without the request', async () => {
    const t = apiKeyApp({
      plugin: {
        permits: () => {
          throw new Error('directory down');
        },
      },
    });

    const owner = await t.user();

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: ['repo:read'],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ code: 'forbidden', reason: 'scope_not_permitted' });

    expect(t.lines).toContainEqual(
      expect.objectContaining({ level: 'error', message: 'API key check failed' }),
    );
  });
});

describe('api keys: verify', () => {
  it('returns the owner, the key id and the granted scopes', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const created = await t.key(owner, { scopes: ['repo:read', 'repo:write'] });
    const verified = await t.verify(created.token);

    expect(verified).toMatchObject({
      ok: true,
      value: {
        user: { id: owner.userId },
        keyId: created.key.id,
        name: 'CI deploy',
        scopes: ['repo:read', 'repo:write'],
      },
    });

    expect(Object.isFrozen(verified.ok && verified.value)).toBe(true);
  });

  it('reads the header from a Fetch Headers, a Node record, a one-item list, in any case', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    const sources = [
      new Headers({ Authorization: `Bearer ${token}` }),
      { authorization: `bearer ${token}` },
      { Authorization: [`BEARER   ${token}  `] },
    ];

    for (const headers of sources)
      expect(await t.auth.apiKeys.verify({ headers, meta: meta() })).toMatchObject({ ok: true });
  });

  it.each([
    [{}, 'api_key_missing'],
    [new Headers(), 'api_key_missing'],
    [{ authorization: undefined }, 'api_key_missing'],
    [{ authorization: 'Basic abc' }, 'invalid_api_key'],
    [{ authorization: 'Bearer' }, 'invalid_api_key'],
    [{ authorization: ['Bearer a', 'Bearer b'] }, 'invalid_api_key'],
    [{ authorization: 7 }, 'invalid_api_key'],
    [{ authorization: `Bearer other_${'0'.repeat(24)}_${'0'.repeat(64)}` }, 'invalid_api_key'],
  ])('refuses %o', async (headers, reason) => {
    const t = apiKeyApp();

    expect(await t.auth.apiKeys.verify({ headers: headers as never, meta: meta() })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason,
    });
  });

  it('writes the last use at most once per interval, only after a match', async () => {
    const t = apiKeyApp({ plugin: { lastUsedInterval: '5m' } });
    const created = await t.key(await t.user());
    const touch = vi.spyOn(t.store, 'touchLastUsed');

    await t.verify(created.token);
    await t.verify(created.token);
    t.clock.advance(4 * 60_000);
    await t.verify(created.token);
    expect(touch).toHaveBeenCalledTimes(1);

    t.clock.advance(60_000);
    await t.verify(created.token);
    expect(touch).toHaveBeenCalledTimes(2);
    expect((await t.store.find(created.key.id))?.lastUsedAt).toBe(t.clock.now());
  });

  it('accepts the URL without a key in it, and a cookie without one', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    expect(
      await t.auth.apiKeys.verify({
        headers: { ...bearer(token), cookie: '__Host-session=abc' },
        url: '/repos?page=%E0%A4%A',
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });
  });
});

describe('api keys: requireScope', () => {
  it('passes a granted scope the owner may use, and refuses the rest', async () => {
    const t = apiKeyApp();
    const owner = await t.user('member');
    const { token } = await t.key(owner, { scopes: ['repo:read'] });
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:read')).toEqual({
      ok: true,
      value: undefined,
    });

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:write', meta())).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'scope_not_granted',
    });

    expect(await t.auth.apiKeys.requireScope(verified.value, 'nonsense')).toMatchObject({
      reason: 'scope_not_granted',
    });
  });
});

describe('api keys: list and revoke', () => {
  it('lists the owner keys newest first, without hashes or secrets', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const first = await t.key(owner, { name: 'first' });

    t.clock.advance(1000);

    const second = await t.key(owner, { name: 'second' });
    const listed = await t.auth.apiKeys.list({ session: owner.session, meta: meta() });

    expect(listed.ok && listed.value.map((k) => k.name)).toEqual(['second', 'first']);
    expect(JSON.stringify(listed)).not.toContain(first.token.split('_')[2]);
    expect(JSON.stringify(listed)).not.toContain(second.token.split('_')[2]);
    expect(JSON.stringify(listed)).not.toContain('hash');
  });

  it("revokes one key of the owner's, answers false for another user's or junk", async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const other = await t.user();
    const created = await t.key(owner);

    expect(
      await t.auth.apiKeys.revoke({ session: other.session, id: created.key.id, meta: meta() }),
    ).toEqual({ ok: true, value: { revoked: false } });

    expect(
      await t.auth.apiKeys.revoke({ session: owner.session, id: 42 as never, meta: meta() }),
    ).toEqual({ ok: true, value: { revoked: false } });

    expect(
      await t.auth.apiKeys.revoke({ session: owner.session, id: created.key.id, meta: meta() }),
    ).toEqual({ ok: true, value: { revoked: true } });

    expect(t.audit.events.find((e) => e.type === 'api_key.revoked')?.data).toEqual({
      key: created.key.id,
      count: 1,
    });
  });

  it('revokes every key of the owner, or of a user for the app', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    await t.key(owner);
    await t.key(owner);

    expect(await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() })).toEqual({
      ok: true,
      value: { revoked: 2 },
    });

    await t.key(owner);

    expect(await t.auth.apiKeys.revokeAllForUser({ userId: owner.userId })).toEqual({
      revoked: 1,
    });

    expect(await t.auth.apiKeys.revokeAllForUser({ userId: owner.userId })).toEqual({
      revoked: 0,
    });
  });

  it('writes no reason of the caller into the audit row of revokeAllForUser', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    await t.key(owner);

    // A plain JavaScript caller can hand over any field.
    const input = { userId: owner.userId, reason: 'invalid_credentials' };

    await t.auth.apiKeys.revokeAllForUser(input as never);

    const revoked = t.audit.events.filter((e) => e.type === 'api_key.revoked');

    expect(revoked).toHaveLength(1);
    expect(revoked[0]).not.toHaveProperty('reason');
  });

  it('refuses list, revoke and revoke-all without a live session', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    await t.auth.logout({ token: owner.token, meta: meta() });

    const expired = { ok: false, code: 'session_expired', reason: 'session_not_active' };

    expect(await t.auth.apiKeys.list({ session: owner.session, meta: meta() })).toEqual(expired);

    expect(await t.auth.apiKeys.revoke({ session: owner.session, id: 'x', meta: meta() })).toEqual(
      expired,
    );

    expect(await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() })).toEqual(
      expired,
    );
  });
});

describe('api keys: revoked with sessions', () => {
  it('revokes keys on the listed reasons only (default: a revert, a reset, a raced link)', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    for (const reason of ['revoke-all', 'password-change', 'logout', 'two-factor-required'])
      await t.auth.context.revokeAllSessions(owner.userId, reason);

    expect(await t.verify(token)).toMatchObject({ ok: true });

    for (const reason of ['email-reverted', 'password-reset', 'oauth-link-raced']) {
      const other = await t.user();
      const { token: fresh } = await t.key(other);

      await t.auth.context.revokeAllSessions(other.userId, reason);
      expect(await t.verify(fresh)).toMatchObject({ ok: false, reason: 'invalid_api_key' });

      expect(
        t.audit.events.find((e) => e.type === 'api_key.revoked' && e.userId === other.userId)
          ?.reason,
      ).toBe(`sessions_${reason}`);
    }
  });

  it('keeps keys through a password reset when the app leaves it out of the list', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['email-reverted'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.auth.context.revokeAllSessions(owner.userId, 'password-reset');
    expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  it("revokes keys on sign out everywhere when the app lists 'revoke-all'", async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['revoke-all'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.auth.sessions.revokeAll({ session: owner.session, meta: meta() });
    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('ignores a revocation before the plugin is bound to an app', async () => {
    const plugin = apiKeys(base({ revokeWithSessions: ['revoke-all'] }));
    const hook = plugin.hooks?.onSessionsRevoked as (c: object) => Promise<void>;

    await expect(hook({ userId: 'u', reason: 'revoke-all' })).resolves.toBeUndefined();
  });

  it('tries the key store again when revoking with the sessions fails once', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    vi.spyOn(t.store, 'revokeAll').mockRejectedValueOnce(new Error('store down'));
    await t.auth.context.revokeAllSessions(owner.userId, 'email-reverted');

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('tries the key store again on a reason that is not one of taking the account back', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['locked-permanently'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    vi.spyOn(t.store, 'revokeAll').mockRejectedValueOnce(new Error('store down'));
    await t.auth.context.revokeAllSessions(owner.userId, 'locked-permanently');

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
  });

  it('writes an audit row and an error when revoking with the sessions fails twice', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['locked-permanently'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    vi.spyOn(t.store, 'revokeAll').mockRejectedValue(new Error('store down'));
    await t.auth.context.revokeAllSessions(owner.userId, 'locked-permanently');

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'api_key.refused',
        userId: owner.userId,
        reason: 'revoke_with_sessions_failed',
        data: { sessions: 'locked-permanently' },
      }),
    );

    expect(t.lines.map((l) => l.message)).toContain(
      'apiKeys: keys not revoked with the sessions; run revokeAllForUser',
    );

    expect(JSON.stringify(t.lines)).not.toContain(token.split('_')[2]);
  });

  it('retries only the store, so a failing audit write never hides a revoke', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['locked-permanently'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);
    const revokeAll = vi.spyOn(t.store, 'revokeAll');
    const emit = t.auth.context.emit.bind(t.auth.context);

    vi.spyOn(t.auth.context, 'emit').mockImplementation(async (event, meta) => {
      if (event.type === 'api_key.revoked') throw new Error('audit down');

      return emit(event, meta);
    });

    await t.auth.context.revokeAllSessions(owner.userId, 'locked-permanently');

    expect(revokeAll).toHaveBeenCalledTimes(1);
    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    expect(t.audit.events.some((e) => e.reason === 'revoke_with_sessions_failed')).toBe(false);
  });

  it('revokes the keys before and after the sessions while the owner takes the account back', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['email-reverted', 'password-reset'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);
    const order: string[] = [];
    const revokeKeys = t.store.revokeAll.bind(t.store);

    vi.spyOn(t.store, 'revokeAll').mockImplementation(async (userId) => {
      const live = await t.auth.context.sessions.findActive(owner.session.id);

      order.push(live ? 'sessions live' : 'sessions gone');

      return revokeKeys(userId);
    });

    await t.auth.context.revokeAllSessions(owner.userId, 'email-reverted');

    // Before, with the sessions report (finds nothing), and after.
    expect(order).toEqual(['sessions live', 'sessions gone', 'sessions gone']);
    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });
    expect(t.audit.events.filter((e) => e.type === 'api_key.revoked')).toHaveLength(1);
  });

  it('fails the flow when the keys cannot be revoked while the owner takes the account back', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    vi.spyOn(t.store, 'revokeAll').mockRejectedValue(new Error('store down'));

    await expect(t.auth.context.revokeAllSessions(owner.userId, 'email-reverted')).rejects.toThrow(
      'apiKeys: keys not revoked while securing the account',
    );

    expect(await t.auth.context.sessions.findActive(owner.session.id)).toBeNull();

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'api_key.refused',
        reason: 'revoke_with_sessions_failed',
        data: { sessions: 'email-reverted' },
      }),
    );

    expect(JSON.stringify(t.lines)).not.toContain(token.split('_')[2]);
  });

  it('revokes the keys when a plugin reports a listed securing reason itself', async () => {
    const t = apiKeyApp({ plugin: { revokeWithSessions: ['revoke-all'] } });
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.auth.context.notifyRevoked(owner.userId, [owner.session.id], 'revoke-all');

    expect(await t.verify(token)).toMatchObject({ ok: false, reason: 'invalid_api_key' });

    expect(t.audit.events.find((e) => e.type === 'api_key.revoked')?.reason).toBe(
      'sessions_revoke-all',
    );
  });

  it('ignores a securing revocation before the plugin is bound, or one it does not list', async () => {
    const plugin = apiKeys(base({ revokeWithSessions: ['revoke-all'] }));
    const hook = plugin.hooks?.secureAccount as (c: object) => Promise<void>;

    await expect(hook({ userId: 'u', reason: 'revoke-all' })).resolves.toBeUndefined();

    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);

    await t.auth.context.revokeAllSessions(owner.userId, 'password-change');
    expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  // What it can see: the members of the RevocationReason type, and every
  // reason the source passes to revokeAllSessions or notifyRevoked as a
  // literal or a *_REVOCATION constant. A reason built at run time and
  // passed in a variable (a refusal's reason) is not visible to it.
  it.skipIf(!hasLocalFilesAndSockets)(
    'knows the RevocationReason members and the reasons the source names',
    () => {
      const files = readdirSync(SRC, { recursive: true, encoding: 'utf8' }).filter((f) =>
        f.endsWith('.ts'),
      );

      const sent = new Set<string>();

      for (const file of files) {
        const text = readFileSync(join(SRC, file), 'utf8');

        for (const m of text.matchAll(/(?:revokeAllSessions|notifyRevoked)\([^)]*?'([a-z-]+)'/gu))
          sent.add(m[1] ?? '');

        for (const m of text.matchAll(/_REVOCATION = '([a-z-]+)'/gu)) sent.add(m[1] ?? '');
      }

      const hooks = readFileSync(join(SRC, 'core/hooks.ts'), 'utf8');
      const type = /export type RevocationReason =([^;]+);/u.exec(hooks)?.[1] ?? '';
      const members = [...type.matchAll(/\| '([a-z-]+)'/gu)].map((m) => m[1] ?? '');

      expect(members.length).toBeGreaterThan(10);

      for (const member of members) sent.add(member);

      expect(sent.size).toBeGreaterThan(5);
      expect([...sent].filter((reason) => !KNOWN_REASONS.has(reason))).toEqual([]);
    },
  );
});

describe('api keys: grants and session standing', () => {
  /** Plain data nested deeper than a frozen view may copy. */
  const deep = () => {
    let value: Record<string, unknown> = {};

    for (let i = 0; i < 80; i++) value = { inner: value };

    return value;
  };

  it('hands the hooks frozen views, and refuses an owner or session no view can be made of', async () => {
    const seen: { user: object; session: object }[] = [];

    const t = apiKeyApp({
      overrides: {
        hooks: {
          beforeSensitiveAction: [
            ({ user, session }) => {
              seen.push({ user, session });
            },
          ],
        },
      },
    });

    const owner = await t.user();

    await t.key(owner);
    expect(Object.isFrozen(seen[0]?.user)).toBe(true);
    expect(Object.isFrozen(seen[0]?.session)).toBe(true);

    const input = {
      session: owner.session,
      name: 'CI',
      scopes: [],
      expiresIn: '1d' as const,
      meta: meta(),
    };

    const user = await t.auth.context.users.findById(owner.userId);
    const findUser = vi.spyOn(t.auth.context.users, 'findById');

    findUser.mockResolvedValueOnce({ ...user, extra: deep() } as never);

    expect(await t.auth.apiKeys.create(input)).toEqual({
      ok: false,
      code: 'forbidden',
      reason: 'user_too_deep',
    });

    const get = t.stores.sessions.get.bind(t.stores.sessions);

    vi.spyOn(t.stores.sessions, 'get').mockImplementationOnce(async (id) => {
      const stored = await get(id);

      return stored && { ...stored, attributes: deep() as never };
    });

    expect(await t.auth.apiKeys.create(input)).toEqual({
      ok: false,
      code: 'forbidden',
      reason: 'session_too_deep',
    });

    const grant = await t.auth.apiKeys.authorizeCreation(input);

    if (!grant.ok) throw new Error(`authorize failed: ${grant.reason}`);

    findUser.mockResolvedValueOnce({ ...user, extra: deep() } as never);

    expect(
      await t.auth.apiKeys.createFromGrant({ grant: grant.value.grant, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'forbidden', reason: 'user_too_deep' });

    expect(t.lines.map((l) => l.message)).toContain(
      'A user or session handed to the hooks could not be frozen; refused',
    );
  });

  it('creates a key that never expires from a grant, under the opt-in', async () => {
    const t = apiKeyApp({ plugin: { allowNonExpiring: NON_EXPIRING_OPT_IN } });
    const owner = await t.user();

    const grant = await t.auth.apiKeys.authorizeCreation({
      session: owner.session,
      name: 'forever CLI',
      scopes: ['repo:read'],
      expiresIn: 'never',
      meta: meta(),
    });

    if (!grant.ok) throw new Error(`authorize failed: ${grant.reason}`);

    const created = await t.auth.apiKeys.createFromGrant({
      grant: grant.value.grant,
      meta: meta(),
    });

    expect(created).toMatchObject({ ok: true, value: { key: { expiresAt: null } } });
  });

  it('creates a key when a standing hook says nothing about enrollment', async () => {
    const t = apiKeyApp({
      overrides: { hooks: { sessionStanding: [() => undefined, () => ({})] } },
    });

    expect(await t.key(await t.user())).toMatchObject({ key: { name: 'CI deploy' } });
  });
});

describe('api keys: startup warnings and settling a new key', () => {
  const unknownReasons = 'apiKeys: revokeWithSessions names reasons no built-in flow sends';

  const noSecondFactor =
    'apiKeys: beforePasswordChange hooks are set but no beforeSensitiveAction hook, so creating a key asks for no second factor';

  it('warns about revokeWithSessions reasons no built-in flow sends', () => {
    const t = apiKeyApp({
      plugin: { revokeWithSessions: ['revoke_all' as never, 'revoke-all'] },
    });

    expect(t.lines).toContainEqual(
      expect.objectContaining({ message: unknownReasons, details: { reasons: 'revoke_all' } }),
    );

    expect(apiKeyApp().lines.map((l) => l.message)).not.toContain(unknownReasons);
  });

  it('warns when beforePasswordChange hooks are set but no beforeSensitiveAction hook', () => {
    const own = apiKeyApp({ overrides: { hooks: { beforePasswordChange: [() => undefined] } } });

    const both = apiKeyApp({
      overrides: {
        hooks: {
          beforePasswordChange: [() => undefined],
          beforeSensitiveAction: [() => undefined],
        },
      },
    });

    expect(own.lines.map((l) => l.message)).toContain(noSecondFactor);
    expect(both.lines.map((l) => l.message)).not.toContain(noSecondFactor);
    expect(apiKeyApp().lines.map((l) => l.message)).not.toContain(noSecondFactor);
  });

  it('answers a request with no key as missing, even from an address with a full window', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 1, window: '5m' } } });
    const ip = '198.51.100.40';

    await t.verify('junk', ip);
    expect(await t.verify('junk', ip)).toMatchObject({ ok: false, code: 'rate_limited' });

    expect(await t.auth.apiKeys.verify({ headers: {}, meta: meta(ip) })).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'api_key_missing',
    });
  });

  it('removes a new key when its session ends while the key is stored', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const create = t.store.create.bind(t.store);

    t.store.create = async (key) => {
      const stored = await create(key);

      await t.auth.context.revokeAllSessions(owner.userId, 'revoke-all');

      return stored;
    };

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'session_expired', reason: 'session_not_active' });

    expect(await t.store.listByUser(owner.userId)).toEqual([]);
    expect(t.audit.events.some((e) => e.type === 'api_key.created')).toBe(false);
  });

  it('removes a new key that a parallel create pushed past maxPerUser', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 1 } });
    const owner = await t.user();
    const create = t.store.create.bind(t.store);

    t.store.create = async (key) => {
      await create({ ...key, id: `${key.id}x`, name: 'parallel' });

      return create(key);
    };

    expect(
      await t.auth.apiKeys.create({
        session: owner.session,
        name: 'CI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toEqual({ ok: false, code: 'forbidden', reason: 'too_many_keys' });

    expect((await t.store.listByUser(owner.userId)).map((k) => k.name)).toEqual(['parallel']);
  });

  it('tries the delete of a refused key again, then audits and throws when it still fails', async () => {
    const t = apiKeyApp({ plugin: { maxPerUser: 1 } });
    const owner = await t.user();
    const create = t.store.create.bind(t.store);

    const input = {
      session: owner.session,
      name: 'CI',
      scopes: [],
      expiresIn: '1d' as const,
      meta: meta(),
    };

    t.store.create = async (key) => {
      await create({ ...key, id: `${key.id}x`, name: 'parallel' });

      return create(key);
    };

    const revoke = vi.spyOn(t.store, 'revoke').mockRejectedValueOnce(new Error('store down'));

    expect(await t.auth.apiKeys.create(input)).toMatchObject({
      ok: false,
      reason: 'too_many_keys',
    });

    expect(revoke).toHaveBeenCalledTimes(2);
    expect((await t.store.listByUser(owner.userId)).map((k) => k.name)).toEqual(['parallel']);

    await t.auth.apiKeys.revokeAll({ session: owner.session, meta: meta() });
    revoke.mockClear();
    revoke.mockRejectedValue(new Error('store down'));

    await expect(t.auth.apiKeys.create(input)).rejects.toThrow('store down');
    expect(revoke).toHaveBeenCalledTimes(2);

    const [stray] = (await t.store.listByUser(owner.userId)).filter((k) => k.name === 'CI');

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({
        type: 'api_key.refused',
        userId: owner.userId,
        reason: 'refused_key_not_deleted',
        data: { key: stray?.id, cause: 'too_many_keys' },
      }),
    );

    expect(t.lines.map((l) => l.message)).toContain(
      'apiKeys: a refused key was not deleted; revoke it',
    );
  });
});

describe('api keys: budgets', () => {
  it('counts a request with no key against no window at all', async () => {
    const t = apiKeyApp({
      plugin: { perIp: { limit: 1, window: '5m' }, perKey: { limit: 1, window: '15m' } },
    });

    const { token } = await t.key(await t.user());
    const ip = '198.51.100.50';
    const hit = vi.spyOn(t.auth.context.throttle, 'hit');
    const peek = vi.spyOn(t.auth.context.throttle, 'peek');

    for (let i = 0; i < 5; i++)
      expect(await t.auth.apiKeys.verify({ headers: {}, meta: meta(ip) })).toMatchObject({
        reason: 'api_key_missing',
      });

    expect(hit).not.toHaveBeenCalled();
    expect(peek).not.toHaveBeenCalled();
    expect(await t.verify(token, ip)).toMatchObject({ ok: true });
  });

  /** An app whose own second factor is the code 'right'. */
  const ownFactor = (limit: number) =>
    apiKeyApp({
      plugin: { perUser: { limit, window: '1h' } },
      overrides: {
        hooks: {
          beforeSensitiveAction: [
            ({ secondFactor }) =>
              secondFactor === 'right'
                ? undefined
                : {
                    refuse: true as const,
                    code: 'invalid_second_factor' as const,
                    reason: 'wrong',
                  },
          ],
        },
      },
    });

  const create = (t: ReturnType<typeof ownFactor>, session: object, secondFactor: string) =>
    t.auth.apiKeys.create({
      session: session as never,
      name: 'CI',
      scopes: [],
      expiresIn: '1d',
      secondFactor,
      meta: meta(),
    });

  it('spends the create budget only after the second factor passed', async () => {
    const t = ownFactor(3);
    const owner = await t.user();

    for (let i = 0; i < 2; i++)
      expect(await create(t, owner.session, 'wrong')).toMatchObject({ reason: 'wrong' });

    for (let i = 0; i < 3; i++)
      expect(await create(t, owner.session, 'right')).toMatchObject({ ok: true });

    expect(await create(t, owner.session, 'right')).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:api-key-user',
    });
  });

  it('still caps refused second-factor attempts, apart from the create budget', async () => {
    const t = ownFactor(2);
    const owner = await t.user();

    expect(await create(t, owner.session, 'wrong')).toMatchObject({ reason: 'wrong' });
    expect(await create(t, owner.session, 'wrong')).toMatchObject({ reason: 'wrong' });

    for (const code of ['wrong', 'right'])
      expect(await create(t, owner.session, code)).toMatchObject({
        code: 'rate_limited',
        reason: 'rate_limited:api-key-step-up',
      });

    expect(t.audit.events.filter((e) => e.reason === 'api-key-step-up')).toHaveLength(1);
  });
});
