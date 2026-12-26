// `auth.oauth.refreshProviderTokens`: a usable access token for the signed-in
// user's linked account, refreshed with the kept refresh token in a single
// flight per account, the rotated refresh token stored before the access
// token is returned.
import { describe, expect, it, vi } from 'vitest';

import { AuthConfigError, type StoredProviderAccount, type StoredProviderTokens } from '../../src';
import { OAuthError, type OAuthProvider, type ProviderTokens } from '../../src/plugins/oauth';
import { UNDATED_FRESH_MS } from '../../src/plugins/oauth/refresh';
import type { Runtime } from '../../src/plugins/oauth/runtime';
import { openTokens, sealTokens } from '../../src/plugins/oauth/sealed-tokens';
import {
  CLAIM_MS,
  meta,
  pause,
  refreshApp,
  TOKEN_LIFE_MS,
  until,
  type RefreshApp,
} from './refresh-setup';
import { ISSUER } from './fixture-idp';
import { oauthApp } from './setup';

const START = Date.UTC(2026, 0, 1);

const refresh = (app: RefreshApp, session: Parameters<RefreshApp['kept']>[0], provider = 'acme') =>
  app.auth.oauth.refreshProviderTokens({ session, provider });

/** Writes only the state of a disable of `userId`: the disable's own token step does not run. */
function disableState(app: RefreshApp, userId: string): void {
  const { users } = app.stores;
  const findDisabled = users.findDisabled?.bind(users);

  users.findDisabled = async (id) =>
    id === userId
      ? { disabledAt: app.clock.now(), reason: 'fraud_hold', actor: null }
      : ((await findDisabled?.(id)) ?? null);
}

/** `tokens` sealed for `userId`'s link of acme's sub-1, as the plugin seals them. */
const sealFor = (app: RefreshApp, userId: string, tokens: ProviderTokens) =>
  sealTokens(
    { settings: { cipher: app.cipher } } as unknown as Runtime,
    { userId, provider: 'acme', subject: 'sub-1' },
    tokens,
  );

/** Moves the subject's row to a user who never had it: with its tokens, or with `tokens` instead. */
async function relinkToAnother(
  app: RefreshApp,
  userId: string,
  tokens?: StoredProviderTokens,
): Promise<StoredProviderAccount> {
  const row = await app.store.find('acme', 'sub-1');

  if (!row) throw new Error('no row');

  const moved = { ...row, userId: 'user-b', ...tokens };

  await app.store.unlinkAll(userId);
  await app.store.link(moved);

  return moved;
}

describe('refreshProviderTokens: when it calls the provider', () => {
  it('answers the kept access token while it has more than a minute left, without a provider call', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens(60_001);

    expect(await refresh(app, session)).toEqual({
      ok: true,
      value: { accessToken: 'access-sub-1', accessTokenExpiresAt: START + TOKEN_LIFE_MS },
    });

    expect(app.idp.refreshes).toEqual([]);
  });

  it('refreshes a token with a minute or less left, and stores the rotated refresh token first', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens(60_000);

    const now = app.clock.now();
    const result = await refresh(app, session);

    expect(result).toEqual({
      ok: true,
      value: { accessToken: 'access-sub-1-r1', accessTokenExpiresAt: now + TOKEN_LIFE_MS },
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);

    expect(await app.kept(session)).toEqual({
      accessToken: 'access-sub-1-r1',
      refreshToken: 'refresh-sub-1-r1',
      accessTokenExpiresAt: now + TOKEN_LIFE_MS,
    });

    // The kept refresh token is the one the provider still accepts.
    expect([...app.idp.grants.keys()]).toEqual(['refresh-sub-1-r1']);
  });

  it('refreshes an expired token, and the next refresh sends the rotated refresh token', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens(-1);
    await refresh(app, session);
    app.ageTokens(0);

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r2' },
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1', 'refresh-sub-1-r1']);
  });

  it('refreshes a token whose expiry the provider did not give', async () => {
    const app = await refreshApp();

    app.idp.tweaks.tokenResponse = ({ expires_in: _, ...body }) => body;

    const { session } = await app.providerUser();

    expect((await app.kept(session))?.accessTokenExpiresAt).toBeNull();

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });
  });

  it('answers a token it refreshed without an expiry for a minute, then refreshes it again', async () => {
    const app = await refreshApp();

    app.idp.tweaks.refreshResponse = ({ expires_in: _, ...body }) => body;

    const { session } = await app.providerUser();

    app.ageTokens();

    expect(await refresh(app, session)).toEqual({
      ok: true,
      value: { accessToken: 'access-sub-1-r1', accessTokenExpiresAt: null },
    });

    app.clock.advance(UNDATED_FRESH_MS - 1);

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);

    app.clock.advance(1);

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r2' },
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1', 'refresh-sub-1-r1']);
  });

  it('keeps the refresh token in use when the provider does not rotate it', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.idp.tweaks.rotate = false;
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });

    expect(await app.kept(session)).toMatchObject({
      accessToken: 'access-sub-1-r1',
      refreshToken: 'refresh-sub-1',
    });
  });
});

describe('refreshProviderTokens: a revoked grant', () => {
  it('drops the kept tokens, keeps the link and answers oauth_reconnect_required', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.idp.revoke('sub-1');
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_reconnect_required',
      reason: 'grant_revoked',
    });

    expect(await app.kept(session)).toBeNull();

    expect(await app.auth.oauth.accounts(session)).toMatchObject({
      ok: true,
      value: [{ provider: 'acme' }],
    });

    expect(app.audit.events.at(-1)).toEqual({
      type: 'oauth.failed',
      userId,
      reason: 'grant_revoked',
      data: { provider: 'acme' },
      meta: undefined,
    });

    // Until the user goes through the provider again.
    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_reconnect_required',
      reason: 'no_tokens',
    });

    expect(app.idp.refreshes).toHaveLength(1);
  });

  it('reads invalid_grant in a 200 answer as revoked too', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.idp.tweaks.refreshResponse = () => ({ error: 'invalid_grant' });
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({ reason: 'grant_revoked' });
    expect(await app.kept(session)).toBeNull();
  });

  it('stores new tokens on a sign-in through the provider, so a refresh works again', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.idp.revoke('sub-1');
    app.ageTokens();
    await refresh(app, session);

    // The user signs in through the provider again: the link stands, so the
    // callback signs the same account in and keeps the new tokens.
    const again = await app.signIn('sub-1');

    expect(again).toMatchObject({ ok: true, value: { kind: 'session', created: false } });

    expect(await app.kept(session)).toMatchObject({
      accessToken: 'access-sub-1',
      refreshToken: 'refresh-sub-1',
    });

    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });
  });
});

describe('refreshProviderTokens: a provider that cannot answer', () => {
  const outages: ReadonlyArray<[string, (app: RefreshApp) => void]> = [
    ['a 503', (app) => void (app.idp.tweaks.refreshDown = () => new Response('', { status: 503 }))],
    [
      'a 400 with another error',
      (app) =>
        void (app.idp.tweaks.refreshDown = () =>
          new Response(JSON.stringify({ error: 'invalid_request' }), { status: 400 })),
    ],
    [
      'a 401 for the client',
      (app) =>
        void (app.idp.tweaks.refreshDown = () =>
          new Response(JSON.stringify({ error: 'invalid_client' }), { status: 401 })),
    ],
    [
      'no access token',
      (app) => void (app.idp.tweaks.refreshResponse = ({ access_token: _, ...rest }) => rest),
    ],
    [
      'a token type other than bearer',
      (app) => void (app.idp.tweaks.refreshResponse = (body) => ({ ...body, token_type: 'mac' })),
    ],
    [
      'an unreachable provider',
      (app) => void (app.idp.tweaks.refreshDown = () => Response.error()),
    ],
  ];

  it.each(outages)('keeps the kept tokens on %s and answers oauth_failed', async (_, outage) => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const before = await app.kept(session);

    outage(app);
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'refresh_failed',
    });

    expect(await app.kept(session)).toEqual(before);
  });

  it('logs the failure by its reason, and no token reaches a log line or an audit row', async () => {
    const warn = vi.fn();
    const app = await refreshApp({ config: { logger: { warn, error: vi.fn() } } });
    const { session } = await app.providerUser();

    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });
    app.ageTokens();
    await refresh(app, session);

    expect(warn).toHaveBeenCalledWith(
      'oauth: a provider token refresh failed; the kept tokens stay',
      { provider: 'acme', userId: session.userId, reason: 'status_503', error: 'OAuthError' },
    );

    const written = JSON.stringify([warn.mock.calls, app.audit.events]);

    expect(written).not.toContain('refresh-sub-1');
    expect(written).not.toContain('access-sub-1');
  });

  /** A process whose `acme` refreshes with `refresh`, the rest as the fixture provider. */
  function withRefresh(
    app: RefreshApp,
    refresh: OAuthProvider['refresh'],
    logger?: Parameters<RefreshApp['otherProcess']>[1],
  ) {
    const { provider } = app;

    return app.otherProcess(
      {
        providers: [
          {
            id: 'acme',
            issuer: ISSUER,
            redirectUri: provider.redirectUri,
            authorizationUrl: (input, context) => provider.authorizationUrl(input, context),
            exchange: (input, context) => provider.exchange(input, context),
            ...(refresh ? { refresh } : {}),
          } satisfies OAuthProvider,
        ],
      },
      logger,
    );
  }

  it.each([
    [
      'an error that is not an OAuthError',
      new TypeError('refresh-sub-1 went wrong'),
      'refresh_failed',
      'TypeError',
    ],
    [
      'an OAuthError whose reason is not one',
      new OAuthError('Bad refresh-sub-1'),
      'refresh_failed',
      'OAuthError',
    ],
    ['a value that is not an error', 'refresh-sub-1', 'refresh_failed', 'string'],
  ])(
    'logs only a fixed reason and the class of %s a provider throws',
    async (_, thrown, reason, name) => {
      const warn = vi.fn();
      const app = await refreshApp();
      const { session } = await app.providerUser();
      const before = await app.kept(session);

      const other = withRefresh(app, () => Promise.reject(thrown as Error), {
        warn,
        error: vi.fn(),
      });

      app.ageTokens();

      expect(await other.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'refresh_failed',
      });

      expect(warn).toHaveBeenCalledWith(
        'oauth: a provider token refresh failed; the kept tokens stay',
        { provider: 'acme', userId: session.userId, reason, error: name },
      );

      expect(JSON.stringify(warn.mock.calls)).not.toContain('refresh-sub-1');
      expect(await app.kept(session)).toEqual(before);
    },
  );

  it('keeps the refresh token in use when a provider answers an empty one', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    const other = withRefresh(app, () =>
      Promise.resolve({
        accessToken: 'access-custom',
        refreshToken: '',
        accessTokenExpiresAt: null,
      }),
    );

    app.ageTokens();

    expect(await other.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
      ok: true,
      value: { accessToken: 'access-custom' },
    });

    expect(await app.kept(session)).toMatchObject({
      accessToken: 'access-custom',
      refreshToken: 'refresh-sub-1',
    });
  });

  it('keeps the tokens when a provider answers a refresh with something that is not tokens', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const before = await app.kept(session);

    const other = withRefresh(app, () =>
      Promise.resolve({ accessToken: '', refreshToken: null } as unknown as ProviderTokens),
    );

    app.ageTokens();

    expect(await other.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'refresh_failed',
    });

    expect(await app.kept(session)).toEqual(before);
  });
});

describe('refreshProviderTokens: what it refuses', () => {
  it('answers oauth_reconnect_required when no refresh token is kept', async () => {
    const app = await refreshApp();

    app.idp.tweaks.tokenResponse = ({ refresh_token: _, ...body }) => body;

    const { session } = await app.providerUser();

    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_reconnect_required',
      reason: 'no_refresh_token',
    });

    expect(app.idp.refreshes).toEqual([]);
  });

  it('reads an empty refresh token an earlier version kept as none', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();
    const row = await app.store.find('acme', 'sub-1');

    // Sealed as an earlier version sealed a provider's empty refresh token: as it came.
    const sealed = await sealFor(app, userId, {
      accessToken: 'access-kept',
      refreshToken: '',
      accessTokenExpiresAt: row?.accessTokenExpiresAt ?? null,
    });

    await app.store.setTokens('acme', 'sub-1', sealed);

    expect(await app.kept(session)).toMatchObject({
      accessToken: 'access-kept',
      refreshToken: null,
    });

    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_reconnect_required',
      reason: 'no_refresh_token',
    });

    expect(app.idp.refreshes).toEqual([]);
  });

  it('answers oauth_reconnect_required for a provider without refresh', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const { provider } = app;

    // The same account seen by a process whose `acme` cannot refresh.
    const other = app.otherProcess({
      providers: [
        {
          id: 'acme',
          issuer: ISSUER,
          redirectUri: provider.redirectUri,
          authorizationUrl: (input, context) => provider.authorizationUrl(input, context),
          exchange: (input, context) => provider.exchange(input, context),
        } satisfies OAuthProvider,
      ],
    });

    app.ageTokens();

    expect(await other.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
      ok: false,
      code: 'oauth_reconnect_required',
      reason: 'refresh_unsupported',
    });

    expect(app.idp.refreshes).toEqual([]);
  });

  it('answers oauth_failed for a linked provider the plugin is no longer configured with', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    const other = app.otherProcess({
      providers: [
        {
          id: 'other',
          redirectUri: 'https://app.example/auth/callback/other',
          authorizationUrl: () => Promise.resolve(new URL('https://idp.example/authorize')),
          exchange: () => Promise.reject(new Error('unused')),
        },
      ],
    });

    app.ageTokens();

    expect(await other.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'unknown_provider',
    });
  });

  it.each([['github'], ['ACME'], ['acme\u0000']])(
    'answers forbidden for a provider the user has not linked (%j)',
    async (provider) => {
      const app = await refreshApp();
      const { session } = await app.providerUser();

      expect(await refresh(app, session, provider)).toMatchObject({
        ok: false,
        code: 'forbidden',
        reason: 'not_linked',
      });
    },
  );

  it('answers session_expired for a session that ended', async () => {
    const app = await refreshApp();

    app.idp.user('sub-1', { email: 'sub-1@example.com', emailVerified: true });

    const signedIn = await app.signIn('sub-1');

    if (!signedIn.ok || signedIn.value.kind !== 'session') throw new Error('sign-in failed');

    await app.auth.logout({ token: signedIn.value.session.token, meta: meta() });

    expect(
      await refresh(app, signedIn.value.session.session as Parameters<RefreshApp['kept']>[0]),
    ).toMatchObject({ ok: false, code: 'session_expired' });
  });

  it('answers session_expired for a session of a disabled account, before any provider call', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    await app.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({ ok: false, code: 'session_expired' });
    expect(app.idp.refreshes).toEqual([]);
  });

  it('answers oauth_failed for a kept token that does not open for the account', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const row = await app.store.find('acme', 'sub-1');

    await app.store.setTokens('acme', 'sub-1', {
      accessToken: row?.refreshToken ?? null,
      refreshToken: row?.accessToken ?? null,
      accessTokenExpiresAt: row?.accessTokenExpiresAt ?? null,
    });

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'token_unreadable',
    });

    expect(app.audit.events.at(-1)).toMatchObject({
      reason: 'token_unreadable',
      data: { provider: 'acme' },
    });
  });

  it('throws AuthConfigError when the plugin keeps no tokens', async () => {
    const app = await oauthApp();
    const { session } = await app.passwordUser();

    await expect(
      app.auth.oauth.refreshProviderTokens({ session, provider: 'acme' }),
    ).rejects.toBeInstanceOf(AuthConfigError);
  });
});

describe('refreshProviderTokens: one refresh per account at a time', () => {
  it('makes one provider call for two parallel refreshes in one process; both get its token', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const first = refresh(app, session);
    const second = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    // Time for the second call to reach the provider too, if it were going to.
    await pause(300);
    release();

    const answers = await Promise.all([first, second]);

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);

    expect(answers.map((answer) => answer.ok && answer.value.accessToken)).toEqual([
      'access-sub-1-r1',
      'access-sub-1-r1',
    ]);

    expect(await app.kept(session)).toMatchObject({ refreshToken: 'refresh-sub-1-r1' });
    // The provider still accepts the kept refresh token: nothing spent it twice.
    expect([...app.idp.grants.keys()]).toEqual(['refresh-sub-1-r1']);
  });

  it('makes one provider call for refreshes in two processes sharing the stores', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const other = app.otherProcess();

    app.ageTokens();

    const release = app.holdRefreshes();
    const first = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const second = other.refreshProviderTokens({ session, provider: 'acme' });

    await pause(300);
    release();

    const answers = await Promise.all([first, second]);

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);

    expect(answers.map((answer) => answer.ok && answer.value.accessToken)).toEqual([
      'access-sub-1-r1',
      'access-sub-1-r1',
    ]);

    expect([...app.idp.grants.keys()]).toEqual(['refresh-sub-1-r1']);
  });

  it('answers a waiting call with oauth_failed when the refresh it waited for failed, keeping the tokens', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const before = await app.kept(session);

    app.ageTokens();
    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });

    const release = app.holdRefreshes();
    const first = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const second = refresh(app, session);

    await pause(150);
    release();

    expect(await first).toMatchObject({ code: 'oauth_failed', reason: 'refresh_failed' });

    expect(await second).toMatchObject({
      code: 'oauth_failed',
      reason: 'concurrent_refresh_failed',
    });

    expect(app.idp.refreshes).toHaveLength(1);
    expect(await app.kept(session)).toEqual(before);

    // Each refusal names the provider of the link it was for.
    expect(app.audit.events.filter((event) => event.type === 'oauth.failed')).toEqual([
      expect.objectContaining({ reason: 'refresh_failed', data: { provider: 'acme' } }),
      expect.objectContaining({ reason: 'concurrent_refresh_failed', data: { provider: 'acme' } }),
    ]);
  });

  it('answers a waiting call with oauth_reconnect_required when the refresh it waited for found the grant revoked', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();
    app.idp.revoke('sub-1');

    const release = app.holdRefreshes();
    const first = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const second = refresh(app, session);

    await pause(150);
    release();

    expect(await first).toMatchObject({ reason: 'grant_revoked' });
    expect(await second).toMatchObject({ code: 'oauth_reconnect_required', reason: 'no_tokens' });
  });

  it('answers a waiting call with session_expired for an account disabled while it waited', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const first = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const second = refresh(app, session);

    await pause(150);
    release();

    expect(await first).toMatchObject({ ok: true, value: { accessToken: 'access-sub-1-r1' } });

    // The disable's state is written but its token step has not run: the new tokens are still kept.
    disableState(app, userId);

    expect(await second).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    expect(await app.store.find('acme', 'sub-1')).toMatchObject({ userId });
  });

  it('looks again after 100 ms, then at doubling gaps of at most a second', async () => {
    const app = await refreshApp();
    const { session, subject } = await app.providerUser();
    const get = vi.spyOn(app.stores.counters, 'get');

    app.ageTokens();
    // A process that claimed the refresh and died before letting go.
    await app.auth.probe.throttle.claimProviderRefresh(app.claimKey(subject), CLAIM_MS);

    vi.useFakeTimers({ toFake: ['setTimeout'] });

    try {
      let answer: Awaited<ReturnType<typeof refresh>> | undefined;

      void refresh(app, session).then((settled) => (answer = settled));

      // Moves the faked timers on in steps, letting the call's own work run between them.
      for (let step = 0; step < 1_000 && !answer; step++) {
        await new Promise<void>((resolve) => setImmediate(resolve));
        await vi.advanceTimersByTimeAsync(100);
      }

      expect(answer).toMatchObject({ reason: 'concurrent_refresh_failed' });
    } finally {
      vi.useRealTimers();
    }

    const looks = get.mock.calls.filter(([key]) => key.startsWith('oref:'));

    // 100, 200, 400 and 800 ms, then a second at a time over the claim's 20 s,
    // where a look every 100 ms would make 200.
    expect(looks).toHaveLength(23);
  });

  it('stops waiting when the claim of a process that died lapses, and refreshes after that', async () => {
    const app = await refreshApp();
    const { session, subject } = await app.providerUser();

    app.ageTokens();
    // A process that claimed the refresh and died before letting go.
    await app.auth.probe.throttle.claimProviderRefresh(app.claimKey(subject), CLAIM_MS);

    const waiting = refresh(app, session);

    await pause(150);
    app.clock.advance(CLAIM_MS);

    expect(await waiting).toMatchObject({
      code: 'oauth_failed',
      reason: 'concurrent_refresh_failed',
    });

    expect(app.idp.refreshes).toEqual([]);

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });
  });

  it.each([
    ['the default 5 s', undefined, CLAIM_MS],
    ['a 2 s', '2s' as const, 2 * 2_000 + 10_000],
  ])('holds the claim for twice %s HTTP timeout plus 10 s', async (_, timeout, window) => {
    const app = await refreshApp();
    const { session, subject } = await app.providerUser();

    const flows = timeout
      ? app.otherProcess({ http: { fetch: app.idp.fetch, timeout } })
      : app.auth.oauth;

    app.ageTokens();

    const release = app.holdRefreshes();
    const first = flows.refreshProviderTokens({ session, provider: 'acme' });

    await until(() => app.idp.refreshes.length === 1);

    expect(await app.auth.probe.throttle.claimProviderRefresh(app.claimKey(subject), 1)).toEqual({
      claimed: false,
      until: app.clock.now() + window,
    });

    release();
    expect(await first).toMatchObject({ ok: true });
  });

  it('answers a waiting call with forbidden when the link went during the refresh it waited for', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const first = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const second = refresh(app, session);

    await pause(150);
    await app.store.unlinkAll(userId);
    release();

    expect(await first).toMatchObject({ code: 'forbidden', reason: 'not_linked' });
    expect(await second).toMatchObject({ code: 'forbidden', reason: 'not_linked' });
    expect(app.idp.refreshes).toHaveLength(1);
  });

  it('answers forbidden for a link removed between its first read and its claim, without a provider call', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();
    const increment = app.stores.counters.increment.bind(app.stores.counters);

    app.ageTokens();

    app.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('oref:')) await app.store.unlinkAll(userId);

      return increment(key, windowMs);
    };

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'not_linked',
    });

    expect(app.idp.refreshes).toEqual([]);
  });

  it('lets go of the claim when the refresh ends, so the next one runs at once', async () => {
    const app = await refreshApp();
    const { session, subject } = await app.providerUser();

    app.ageTokens();
    await refresh(app, session);

    expect(await app.auth.probe.throttle.providerRefreshHeld(app.claimKey(subject))).toBe(false);

    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });
    app.ageTokens();
    await refresh(app, session);

    expect(await app.auth.probe.throttle.providerRefreshHeld(app.claimKey(subject))).toBe(false);
  });

  it('logs a claim it could not let go of, and keeps its answer', async () => {
    const error = vi.fn();
    const app = await refreshApp({ config: { logger: { warn: vi.fn(), error } } });
    const { session, userId } = await app.providerUser();
    const reset = app.stores.counters.reset.bind(app.stores.counters);

    app.stores.counters.reset = (key) =>
      key.startsWith('oref:') ? Promise.reject(new Error('down')) : reset(key);

    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });

    expect(error).toHaveBeenCalledWith('oauth: a provider refresh claim was not released', {
      provider: 'acme',
      userId,
      error: 'down',
    });
  });

  it('answers with tokens a refresh stored between its first read and its claim, without a provider call', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const other = app.otherProcess();
    const increment = app.stores.counters.increment.bind(app.stores.counters);
    let raced = false;

    app.ageTokens();

    app.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('oref:') && !raced) {
        raced = true;
        // Another process refreshes the account completely, claim and all.
        await other.refreshProviderTokens({ session, provider: 'acme' });
      }

      return increment(key, windowMs);
    };

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);
  });

  it('answers session_expired, not the tokens another refresh stored before its claim, for an account disabled meanwhile', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();
    const other = app.otherProcess();
    const increment = app.stores.counters.increment.bind(app.stores.counters);
    let raced = false;

    app.ageTokens();

    app.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('oref:') && !raced) {
        raced = true;
        await other.refreshProviderTokens({ session, provider: 'acme' });
        disableState(app, userId);
      }

      return increment(key, windowMs);
    };

    expect(await refresh(app, session)).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    expect(app.idp.refreshes).toEqual(['refresh-sub-1']);
  });
});

describe('refreshProviderTokens: how often it calls the provider', () => {
  it('calls the provider at most five times a minute per account, across processes', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();
    const other = app.otherProcess();

    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });
    app.ageTokens();

    for (const flows of [app.auth.oauth, other, app.auth.oauth, other, app.auth.oauth])
      expect(await flows.refreshProviderTokens({ session, provider: 'acme' })).toMatchObject({
        reason: 'refresh_failed',
      });

    expect(app.idp.refreshes).toHaveLength(5);

    for (const flows of [app.auth.oauth, other])
      expect(await flows.refreshProviderTokens({ session, provider: 'acme' })).toEqual({
        ok: false,
        code: 'rate_limited',
        reason: 'rate_limited:oauth-refresh',
        retryAfterSeconds: 60,
      });

    expect(app.idp.refreshes).toHaveLength(5);

    expect(app.audit.events.filter((event) => event.type === 'rate_limit.exceeded')).toEqual([
      { type: 'rate_limit.exceeded', reason: 'oauth-refresh', meta: undefined },
    ]);

    app.idp.tweaks.refreshDown = undefined;
    app.clock.advance(60_000);

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });
  });

  it('counts only provider calls: a fresh kept token and a waiting call do not', async () => {
    const app = await refreshApp({ plugin: { perRefresh: { limit: 1, window: '1m' } } });
    const { session } = await app.providerUser();

    for (let call = 0; call < 3; call++)
      expect(await refresh(app, session)).toMatchObject({ ok: true });

    app.ageTokens();

    const release = app.holdRefreshes();
    const answers = [refresh(app, session), refresh(app, session), refresh(app, session)];

    await until(() => app.idp.refreshes.length === 1);
    await pause(150);
    release();

    expect((await Promise.all(answers)).map((answer) => answer.ok)).toEqual([true, true, true]);
    expect(app.idp.refreshes).toHaveLength(1);
  });

  it('answers rate_limited to a call that waited for a refresh over the limit', async () => {
    const app = await refreshApp({ plugin: { perRefresh: { limit: 1, window: '1m' } } });
    const { session } = await app.providerUser();
    const increment = app.stores.counters.increment.bind(app.stores.counters);
    let claims = 0;
    let waiting: ReturnType<typeof refresh> | undefined;

    app.ageTokens();
    app.idp.tweaks.refreshDown = () => new Response('', { status: 503 });

    // The one provider call of the window.
    expect(await refresh(app, session)).toMatchObject({ reason: 'refresh_failed' });

    app.idp.tweaks.refreshDown = undefined;

    app.stores.counters.increment = async (key, windowMs) => {
      if (key.startsWith('oref:')) {
        const claim = await increment(key, windowMs);

        claims++;

        return claim;
      }

      // The holder reaches the limit: a second call finds its claim held first.
      if (key.startsWith('rl:oauth-refresh:') && !waiting) {
        waiting = refresh(app, session);
        await until(() => claims === 2);
      }

      return increment(key, windowMs);
    };

    const limited = {
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:oauth-refresh',
      retryAfterSeconds: 60,
    };

    expect(await refresh(app, session)).toEqual(limited);
    expect(await waiting).toEqual(limited);
    expect(app.idp.refreshes).toHaveLength(1);

    // One audit row for the window: the waiting call writes none.
    expect(app.audit.events.filter((event) => event.type === 'rate_limit.exceeded')).toHaveLength(
      1,
    );

    expect(app.audit.events.filter((event) => event.type === 'oauth.failed')).toHaveLength(1);
  });
});

describe('refreshProviderTokens: writes that race it', () => {
  it('keeps tokens a sign-in stored during the refresh, and answers with its own token', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    app.idp.tweaks.holdRefresh = undefined;
    await app.signIn('sub-1');

    const signedIn = await app.kept(session);

    release();

    expect(await pending).toMatchObject({ ok: true, value: { accessToken: 'access-sub-1-r1' } });
    expect(await app.kept(session)).toEqual(signedIn);
  });

  it('keeps tokens a sign-in stored during a refresh the provider refused as revoked, and answers with them', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    app.ageTokens();
    app.idp.tweaks.refreshDown = () => Response.json({ error: 'invalid_grant' }, { status: 400 });

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    app.idp.tweaks.holdRefresh = undefined;
    await app.signIn('sub-1');

    const signedIn = await app.kept(session);

    release();

    expect(await pending).toEqual({
      ok: true,
      value: {
        accessToken: signedIn?.accessToken,
        accessTokenExpiresAt: signedIn?.accessTokenExpiresAt,
      },
    });

    expect(await app.kept(session)).toEqual(signedIn);
  });

  it('answers session_expired, not the tokens a sign-in stored during a revoked refresh, for an account disabled meanwhile', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();
    app.idp.tweaks.refreshDown = () => Response.json({ error: 'invalid_grant' }, { status: 400 });

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    app.idp.tweaks.holdRefresh = undefined;
    await app.signIn('sub-1');

    const signedIn = await app.store.find('acme', 'sub-1');

    disableState(app, userId);
    release();

    expect(await pending).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    // The sign-in's tokens are not the revoked ones: the disable's own token step drops them.
    expect(signedIn?.accessToken).not.toBeNull();
    expect(await app.store.find('acme', 'sub-1')).toEqual(signedIn);
  });

  it('writes nothing for a link removed during a refresh the provider refused as revoked', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();
    app.idp.tweaks.refreshDown = () => Response.json({ error: 'invalid_grant' }, { status: 400 });

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    await app.store.unlinkAll(userId);
    release();

    expect(await pending).toMatchObject({ ok: false, code: 'forbidden', reason: 'not_linked' });
    expect(await app.store.find('acme', 'sub-1')).toBeNull();
  });

  it('writes nothing for a link removed during the refresh', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    await app.store.unlinkAll(userId);
    release();

    expect(await pending).toMatchObject({ ok: false, code: 'forbidden', reason: 'not_linked' });
    expect(await app.store.find('acme', 'sub-1')).toBeNull();
  });

  it('hands no token to, and keeps none for, an account disabled during the refresh', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    await app.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    release();

    expect(await pending).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    const row = await app.store.find('acme', 'sub-1');

    expect(row).toMatchObject({ accessToken: null, refreshToken: null, userId });
  });

  it('drops the tokens it stored for an account whose disabled state landed during the refresh', async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    // Only the state: the disable's own token step has not run.
    disableState(app, userId);

    release();

    expect(await pending).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'disabled_account',
    });

    expect(await app.store.find('acme', 'sub-1')).toMatchObject({
      userId,
      accessToken: null,
      refreshToken: null,
    });
  });

  /** Runs `race` once, just before the plugin's conditional token write reaches the store. */
  function beforeTheWrite(app: RefreshApp, race: () => Promise<void>) {
    const replace = app.store.replaceTokens.bind(app.store);
    let raced = false;

    app.store.replaceTokens = async (input) => {
      if (!raced) {
        raced = true;
        await race();
      }

      return replace(input);
    };
  }

  it.each([
    ['a refresh', undefined, 'access-sub-1-r1'],
    ['a refresh the provider refused as revoked', 'revoked', null],
  ] as const)(
    'keeps tokens a sign-in stored between the last read and the write of %s',
    async (_, outcome, own) => {
      const app = await refreshApp();
      const { session } = await app.providerUser();
      let signedIn: ProviderTokens | null = null;

      if (outcome === 'revoked')
        app.idp.tweaks.refreshDown = () =>
          Response.json({ error: 'invalid_grant' }, { status: 400 });

      app.ageTokens();

      beforeTheWrite(app, async () => {
        app.idp.tweaks.refreshDown = undefined;
        await app.signIn('sub-1');
        signedIn = await app.kept(session);
      });

      const answer = await refresh(app, session);

      expect(signedIn).not.toBeNull();
      expect(await app.kept(session)).toEqual(signedIn);

      // Its own new token, or, with the grant revoked, the sign-in's.
      expect(answer).toMatchObject({
        ok: true,
        value: { accessToken: own ?? (signedIn as ProviderTokens | null)?.accessToken },
      });
    },
  );

  it.each([
    ['a refresh', undefined],
    ['a refresh the provider refused as revoked', 'revoked'],
  ] as const)(
    "writes nothing to another user's row the subject moved to between the last read and the write of %s",
    async (_, outcome) => {
      const app = await refreshApp();
      const { session, userId } = await app.providerUser();
      let moved: StoredProviderAccount | null = null;

      if (outcome === 'revoked')
        app.idp.tweaks.refreshDown = () =>
          Response.json({ error: 'invalid_grant' }, { status: 400 });

      app.ageTokens();

      beforeTheWrite(app, async () => {
        moved = await relinkToAnother(app, userId);
      });

      expect(await refresh(app, session)).toMatchObject({
        ok: false,
        code: 'forbidden',
        reason: 'not_linked',
      });

      expect(moved).not.toBeNull();
      expect(await app.store.find('acme', 'sub-1')).toEqual(moved);
    },
  );
});

describe('refreshProviderTokens: on a store without replaceTokens', () => {
  /** The app's store as one written before `replaceTokens`: the refresh reads, then writes. */
  function withoutReplace(app: RefreshApp): void {
    // The method lives on the class: an own property of undefined hides it.
    Object.assign(app.store, { replaceTokens: undefined });
  }

  it('stores the rotated refresh token, and drops the tokens of a revoked grant', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    withoutReplace(app);
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({
      ok: true,
      value: { accessToken: 'access-sub-1-r1' },
    });

    expect(await app.kept(session)).toMatchObject({ refreshToken: 'refresh-sub-1-r1' });

    app.idp.revoke('sub-1');
    app.ageTokens();

    expect(await refresh(app, session)).toMatchObject({ reason: 'grant_revoked' });
    expect(await app.kept(session)).toBeNull();
  });

  it('keeps tokens a sign-in stored during the provider call, read again before the write', async () => {
    const app = await refreshApp();
    const { session } = await app.providerUser();

    withoutReplace(app);
    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);
    app.idp.tweaks.holdRefresh = undefined;
    await app.signIn('sub-1');

    const signedIn = await app.kept(session);

    release();

    expect(await pending).toMatchObject({ ok: true, value: { accessToken: 'access-sub-1-r1' } });
    expect(await app.kept(session)).toEqual(signedIn);
  });

  it("writes nothing to another user's row the subject moved to during the provider call", async () => {
    const app = await refreshApp();
    const { session, userId } = await app.providerUser();

    withoutReplace(app);
    app.ageTokens();

    const release = app.holdRefreshes();
    const pending = refresh(app, session);

    await until(() => app.idp.refreshes.length === 1);

    const row = await app.store.find('acme', 'sub-1');
    const moved = { ...(row as StoredProviderAccount), userId: 'user-b' };

    await app.store.unlinkAll(userId);
    await app.store.link(moved);
    release();

    expect(await pending).toMatchObject({ ok: false, code: 'forbidden', reason: 'not_linked' });
    expect(await app.store.find('acme', 'sub-1')).toEqual(moved);
  });

  it.each([
    ['a refresh', undefined, { ok: true, value: { accessToken: 'access-sub-1-r1' } }, 'unreadable'],
    ['a refresh the provider refused as revoked', 'revoked', { reason: 'grant_revoked' }, null],
  ] as const)(
    "writes into another user's row the subject moved to between the re-read and the write of %s (the gap such a store leaves)",
    async (_, outcome, answered, theirsNow) => {
      const app = await refreshApp();
      const { session, userId } = await app.providerUser();
      const setTokens = app.store.setTokens.bind(app.store);
      let relinked = false;

      const theirs = await sealFor(app, 'user-b', {
        accessToken: 'access-b',
        refreshToken: 'refresh-b',
        accessTokenExpiresAt: null,
      });

      withoutReplace(app);

      if (outcome === 'revoked') app.idp.revoke('sub-1');

      app.ageTokens();

      // The subject goes to another user, with tokens of their own, after the re-read.
      app.store.setTokens = async (provider, subject, tokens) => {
        if (!relinked) {
          relinked = true;
          await relinkToAnother(app, userId, theirs);
        }

        return setTokens(provider, subject, tokens);
      };

      const answer = await refresh(app, session);
      const row = (await app.store.find('acme', 'sub-1')) as StoredProviderAccount;

      expect(relinked).toBe(true);
      expect(row.userId).toBe('user-b');

      expect(await openTokens(app.cipher, 'user-b', { ...row, ...theirs })).toMatchObject({
        accessToken: 'access-b',
      });

      expect(answer).toMatchObject(answered);
      // The refresh's tokens, which do not open for the other user, or, on a revoked grant, none.
      expect(await openTokens(app.cipher, 'user-b', row)).toBe(theirsNow);
    },
  );
});
