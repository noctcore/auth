// What the plugins refuse, and what they audit when they do, in the corners
// the flow tests did not pin: a session that is stale, borrowed or of a
// disabled account, and option values that only look right. The mutation run
// (`bun run test:mutation`) holds these to account.
import { describe, expect, it, vi } from 'vitest';

import type { StoredSession } from '../../src';
import { OAuthError } from '../../src/plugins/oauth';
import { checkAllowedPath } from '../../src/plugins/oauth/return-to';
import { apiKeyApp } from '../api-keys/setup';
import { deviceApp } from '../device-code/setup';
import { provider, TENANT } from '../oauth/entra-setup';
import { oauthApp } from '../oauth/setup';
import { meta } from './setup';

type Stores = ReturnType<typeof apiKeyApp>['stores'];
type Session = StoredSession<Record<string, never>>;

/** Marks the account disabled in the user store, leaving its sessions alone. */
function disableOnly(stores: Stores, userId: string): void {
  const state = stores.users.findAccountState?.bind(stores.users);
  const find = stores.users.findDisabled?.bind(stores.users);

  stores.users.findDisabled = async (id) =>
    id === userId ? ({ reason: 'support' } as never) : ((await find?.(id)) ?? null);

  if (state)
    stores.users.findAccountState = async (id) => {
      const found = await state(id);

      return found !== null && id === userId
        ? { ...found, disabled: { reason: 'support' } as never }
        : found;
    };
}

const lastRow = (app: { audit: { events: readonly { type: string }[] } }, type: string) =>
  app.audit.events.filter((e) => e.type === type).at(-1);

/** `session` with the user id of someone else, as a hand-built object would be. */
const borrowed = (session: Session, userId: string): Session => ({ ...session, userId });

describe('Entra ID options', () => {
  it('takes a tenant id only when the whole value is one', () => {
    for (const tenant of [`x${TENANT}`, `${TENANT}x`])
      expect(() => provider({ tenant }), tenant).toThrow('tenant must be a tenant id');
  });

  it('names a scopes option that is no list', () => {
    expect(() => provider({ scopes: 'openid profile' as never })).toThrow(
      'entraId microsoft: scopes',
    );
  });
});

describe('OAuth refusals', () => {
  it('takes only a path as an allowed return address, not a URL of the stand-in origin', () => {
    expect(() => checkAllowedPath('returnTo', 'https://return-to.invalid/app')).toThrow(
      'returnTo must be app-relative paths',
    );
  });

  it('keeps a provider reason spelled like a result code out of the audit row', async () => {
    const t = await oauthApp();
    const exchange = t.provider.exchange.bind(t.provider);

    Object.assign(t.provider, {
      exchange: async (...args: Parameters<typeof exchange>) => {
        await exchange(...args);

        throw new OAuthError('internal');
      },
    });

    t.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await t.signIn('s')).toMatchObject({ ok: false, reason: 'exchange_failed' });
  });

  it('files a disabled account that asks to link under oauth.link_refused', async () => {
    const t = await oauthApp();
    const ada = await t.passwordUser();

    disableOnly(t.stores, ada.userId);

    await t.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() });

    expect(lastRow(t, 'oauth.link_refused')).toMatchObject({ userId: ada.userId });
  });
});

describe('API keys and the session that acts', () => {
  it('names the user on the row of a create with a session that is not fresh', async () => {
    const t = apiKeyApp();
    const owner = await t.user();

    t.clock.advance(11 * 60_000);

    expect(
      (
        await t.auth.apiKeys.create({
          session: owner.session,
          name: 'cli',
          scopes: ['repo:read'],
          expiresIn: '90d',
          meta: meta(),
        })
      ).ok,
    ).toBe(false);

    expect(lastRow(t, 'api_key.refused')).toMatchObject({ userId: owner.userId });
  });

  it('lists nothing for a session that carries someone else’s user id', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const other = await t.user();

    await t.key(owner);

    expect(
      await t.auth.apiKeys.list({ session: borrowed(other.session, owner.userId), meta: meta() }),
    ).toMatchObject({ ok: false, code: 'session_expired' });
  });
});

describe('device approvals and the session that acts', () => {
  it('lets a disabled account look a code up, and names it when its approval is refused', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { userCode } = await t.start();

    disableOnly(t.stores, owner.userId);

    expect(
      await t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() }),
    ).toMatchObject({ ok: true });

    expect((await t.approve(owner, userCode)).ok).toBe(false);
    expect(lastRow(t, 'device_code.refused')).toMatchObject({ userId: owner.userId });
  });

  it('refuses a session that carries someone else’s user id', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const other = await t.user();
    const { userCode } = await t.start();

    expect(
      await t.auth.deviceCode.lookup({
        session: borrowed(other.session, owner.userId),
        userCode,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired' });
  });

  it('reads no session store for an object that names no session', async () => {
    const t = deviceApp();
    const { userCode } = await t.start();
    const get = vi.spyOn(t.stores.sessions, 'get');

    for (const session of [null, {}]) {
      expect(
        await t.auth.deviceCode.lookup({ session: session as never, userCode, meta: meta() }),
      ).toMatchObject({ ok: false, code: 'session_expired' });
    }

    expect(get).not.toHaveBeenCalled();
  });
});
