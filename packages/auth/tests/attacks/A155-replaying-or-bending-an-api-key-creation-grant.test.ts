// A155: replaying or bending an API key creation grant (the device-code path).
//
// A device-code login approves in the browser and hands the key to a CLI that
// polls later, with no session. If the polling side could mint a key without
// the checks `create` runs, it would be the bypass: redeem the approval twice
// for two keys, edit it for more scopes or another owner, redeem it long after,
// or redeem it after the owner was demoted or disabled, or after the session
// that approved it was revoked (the owner took the account back from a thief
// who approved their own device code).
//
// Stopped by: plugins/api-keys/create.ts (`authorizeCreation` runs every check
//   `create` runs and stores the checked request as a one-time link token, 256
//   random bits kept only as a SHA-256 under a purpose that pins the key id;
//   `createFromGrant` spends it atomically, needs the approving session still
//   live, then checks the owner, that session's two-factor standing, the
//   scopes, the expiry rules and the cap again,
//   and reads the session and the cap once more after the key is stored; a key
//   id already taken is never minted again),
//   tokens/one-time-tokens.ts (`issueLink`, `redeemLink`),
//   plugins/api-keys/options.ts (`grantTtl`, at most 15 minutes).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';

type App = ReturnType<typeof apiKeyApp>;

async function approved(t: App, scopes: string[] = ['repo:read']) {
  const owner = await t.user('admin');

  const grant = await t.auth.apiKeys.authorizeCreation({
    session: owner.session,
    name: 'laptop CLI',
    scopes,
    expiresIn: '90d',
    meta: meta(),
  });

  if (!grant.ok) throw new Error(`authorize failed: ${grant.reason}`);

  return { owner, ...grant.value };
}

const redeem = (t: App, grant: string) => t.auth.apiKeys.createFromGrant({ grant, meta: meta() });

describe('A155: replaying or bending an API key creation grant', () => {
  it('mints one key per grant, and hands the approving side no secret', async () => {
    const t = apiKeyApp();
    const { grant, key, expiresAt } = await approved(t);

    expect(JSON.stringify({ grant, key })).not.toMatch(/acme_[0-9a-f]{24}_[0-9a-f]{64}/u);
    expect(expiresAt).toBe(t.clock.now() + 10 * 60_000);

    const first = await redeem(t, grant);

    expect(first).toMatchObject({ ok: true, value: { key: { id: key.id, name: 'laptop CLI' } } });

    const replays = await Promise.all([redeem(t, grant), redeem(t, grant)]);

    for (const replay of replays)
      expect(replay).toMatchObject({ ok: false, code: 'invalid_token', reason: 'grant_unknown' });
  });

  it('mints nothing again after the key it made was revoked', async () => {
    const t = apiKeyApp();
    const { grant, owner, key } = await approved(t);

    await redeem(t, grant);
    await t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() });
    expect(await redeem(t, grant)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });

  it('refuses an edited, malformed or expired grant', async () => {
    const t = apiKeyApp();
    const { grant, owner } = await approved(t);
    const [id = '', token = ''] = grant.split('.');

    for (const bent of [
      `${'0'.repeat(24)}.${token}`,
      `${id}.${'0'.repeat(64)}`,
      `${id}.${token}.extra`,
      `${id}${token}`,
      42,
    ])
      expect(await redeem(t, bent as never)).toMatchObject({
        ok: false,
        code: 'invalid_token',
        reason: 'grant_unknown',
      });

    t.clock.advance(10 * 60_000);

    expect(await redeem(t, grant)).toMatchObject({
      ok: false,
      code: 'invalid_token',
      reason: 'grant_expired',
    });

    expect(t.audit.events.at(-1)).toMatchObject({ userId: owner.userId });
  });

  it('checks the owner again: demoted, disabled, deleted or out of room since the approval', async () => {
    const disabled = new Set<string>();
    const t = apiKeyApp({ plugin: { isActive: (u) => !disabled.has(u.id), maxPerUser: 1 } });

    const demoted = await approved(t, ['admin']);

    t.roles.set(demoted.owner.userId, 'viewer');
    expect(await redeem(t, demoted.grant)).toMatchObject({ reason: 'scope_not_permitted' });

    const off = await approved(t);

    disabled.add(off.owner.userId);
    expect(await redeem(t, off.grant)).toMatchObject({ reason: 'owner_inactive' });

    const gone = await approved(t);

    await t.stores.users.softDelete(gone.owner.userId);
    expect(await redeem(t, gone.grant)).toMatchObject({ reason: 'owner_missing' });

    const full = await approved(t, []);

    await t.key(full.owner, { scopes: [] });
    expect(await redeem(t, full.grant)).toMatchObject({ reason: 'too_many_keys' });
  });

  it('refuses a grant whose scopes or expiry the rules no longer allow', async () => {
    const t = apiKeyApp();
    const consume = t.stores.tokens.consume.bind(t.stores.tokens);

    const bend = (data: Record<string, string>) =>
      vi.spyOn(t.stores.tokens, 'consume').mockImplementationOnce(async (purpose, hash) => {
        const found = await consume(purpose, hash);

        return found && { ...found, data: { ...found.data, ...data } };
      });

    const removed = await approved(t);

    bend({ scopes: 'repo:read retired:scope' });
    expect(await redeem(t, removed.grant)).toMatchObject({ reason: 'scope_not_permitted' });

    const longer = await approved(t);

    bend({ ttl: String(400 * 86_400_000) });
    expect(await redeem(t, longer.grant)).toMatchObject({ reason: 'invalid_expiry' });

    const forever = await approved(t);

    bend({ ttl: 'never' });
    expect(await redeem(t, forever.grant)).toMatchObject({ reason: 'invalid_expiry' });

    const empty = await approved(t, []);
    const minted = await redeem(t, empty.grant);

    expect(minted).toMatchObject({ ok: true, value: { key: { scopes: [] } } });

    const unbound = await approved(t);

    vi.spyOn(t.stores.tokens, 'consume').mockImplementationOnce(async (purpose, hash) => {
      const found = await consume(purpose, hash);

      if (!found) return found;

      const { session: _session, ...data } = found.data;

      return { ...found, data };
    });

    expect(await redeem(t, unbound.grant)).toMatchObject({ reason: 'grant_session_ended' });
  });

  it('runs the checks of create before it issues a grant', async () => {
    const t = apiKeyApp();
    const owner = await t.user('viewer');

    expect(
      await t.auth.apiKeys.authorizeCreation({
        session: owner.session,
        name: 'CLI',
        scopes: ['admin'],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, reason: 'scope_not_permitted' });

    t.clock.advance(10 * 60_000 + 1);

    expect(
      await t.auth.apiKeys.authorizeCreation({
        session: owner.session,
        name: 'CLI',
        scopes: [],
        expiresIn: '1d',
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'fresh_auth_required' });
  });

  it('mints nothing once the approving session was revoked, whatever the reason', async () => {
    for (const reason of ['revoke-all', 'email-reverted', 'logout'] as const) {
      const t = apiKeyApp();
      const { owner, grant } = await approved(t);

      if (reason === 'logout') await t.auth.logout({ token: owner.token, meta: meta() });
      else await t.auth.context.revokeAllSessions(owner.userId, reason);

      expect(await redeem(t, grant)).toEqual({
        ok: false,
        code: 'invalid_token',
        reason: 'grant_session_ended',
      });

      expect(await t.store.listByUser(owner.userId)).toEqual([]);
    }
  });

  it('removes the key when the session is revoked while it is stored', async () => {
    const t = apiKeyApp();
    const { owner, grant } = await approved(t);
    const create = t.store.create.bind(t.store);

    t.store.create = async (key) => {
      const stored = await create(key);

      await t.auth.context.revokeAllSessions(owner.userId, 'revoke-all');

      return stored;
    };

    expect(await redeem(t, grant)).toMatchObject({ ok: false, code: 'session_expired' });
    expect(await t.store.listByUser(owner.userId)).toEqual([]);
  });

  it('mints nothing for an owner who came to owe a second factor since the approval', async () => {
    for (const state of ['grace', 'enrollment-only'] as const) {
      let owes = false;

      const t = apiKeyApp({
        overrides: {
          hooks: {
            sessionStanding: [
              () =>
                owes ? { twoFactor: { state, graceEndsAt: Date.UTC(2099, 0, 1) } } : undefined,
            ],
          },
        },
      });

      const { grant, owner } = await approved(t);

      owes = true;

      expect(await redeem(t, grant)).toEqual({
        ok: false,
        code: 'two_factor_enrollment_required',
        reason: state === 'grace' ? 'enrollment_pending' : 'enrollment_only',
      });

      expect(await t.store.listByUser(owner.userId)).toEqual([]);
    }
  });
});
