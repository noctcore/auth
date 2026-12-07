// The OAuth plugin's answers to a review: a failed sign-up, sealed provider
// tokens, refusals before an auto-link, a callback whose store throws, the
// discovery cache, a changed issuer and the challenge finished through the
// two-factor plugin.
import { describe, expect, it, vi } from 'vitest';
import { refuse } from '../../src';
import type { OAuthProvider } from '../../src/plugins/oauth';
import { AuthCore } from '../../src/core/auth-core';
import { fail } from '../../src/shared/errors';
import { frozenUser } from '../../src/shared/frozen';
import { Throttle } from '../../src/throttle/throttle';
import { testCipher } from '../two-factor/setup';
import { ISSUER } from './fixture-idp';
import { meta, oauthApp } from './setup';

/** The blank state cookie a callback answers with. */
const COOKIE_CLEARED = { value: '' };

describe('a sign-up whose link fails', () => {
  it('leaves a finished, verified account whose afterRegister hooks ran, and answers link_conflict', async () => {
    const afterRegister = vi.fn();
    const app = await oauthApp({ config: { hooks: { afterRegister } } });

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });

    const user = await app.stores.users.findCredentialByEmail('new@example.com' as never);

    expect(user?.emailVerified).toBe(true);
    expect(afterRegister).toHaveBeenCalledTimes(1);
  });

  it('sends no provider-linked mail when the retry links the account that sign-up left', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'link_conflict' });
    expect(await app.signIn('s')).toMatchObject({ ok: true, value: { kind: 'session' } });
    expect(app.mailer.last('provider-linked')).toBeUndefined();

    // An account that had a way in (a password) does hear of the link.
    await app.passwordUser('ada@example.com');
    app.idp.user('t', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('t')).toMatchObject({ ok: true });
    expect(app.mailer.last('provider-linked')).toMatchObject({ to: 'ada@example.com' });
  });

  it('answers oauth_failed with the state cookie cleared when the store throws on the link', async () => {
    const afterRegister = vi.fn();
    const error = vi.fn();

    const app = await oauthApp({
      config: { hooks: { afterRegister }, logger: { warn: vi.fn(), error } },
    });

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockRejectedValueOnce(new Error('database down'));

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'internal_error',
      clearStateCookie: COOKIE_CLEARED,
    });

    expect(afterRegister).toHaveBeenCalledTimes(1);
    expect(error).toHaveBeenCalledWith('oauth: the callback failed', expect.anything());
  });
});

describe('a callback whose store throws after the state was spent', () => {
  it('still clears the state cookie', async () => {
    const app = await oauthApp({ config: { logger: { warn: vi.fn(), error: vi.fn() } } });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });
    vi.spyOn(app.store, 'find').mockRejectedValueOnce(new Error('database down'));

    expect(await app.signIn('s')).toMatchObject({
      code: 'oauth_failed',
      reason: 'internal_error',
      clearStateCookie: COOKIE_CLEARED,
    });
  });
});

describe('sealed provider tokens', () => {
  async function withTokens() {
    const app = await oauthApp({
      plugin: { tokens: { cipher: testCipher().cipher } },
      config: { logger: { warn: vi.fn(), error: vi.fn() } },
    });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const session = result.value.session.session;
    const [account] = await app.store.listByUser(session.userId);

    if (!account?.accessToken || !account.refreshToken) throw new Error('no tokens kept');

    return { app, session, account };
  }

  it('opens tokens sealed for their account', async () => {
    const { app, session } = await withTokens();

    expect(await app.auth.oauth.providerTokens({ session, provider: 'acme' })).toMatchObject({
      ok: true,
      value: { accessToken: 'access-s', refreshToken: 'refresh-s' },
    });
  });

  it('opens an access token kept without a refresh token', async () => {
    const { app, session, account } = await withTokens();

    await app.store.setTokens('acme', account.subject, {
      accessToken: account.accessToken,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    expect(await app.auth.oauth.providerTokens({ session, provider: 'acme' })).toMatchObject({
      ok: true,
      value: { accessToken: 'access-s', refreshToken: null },
    });
  });

  it('refuses a ciphertext moved to another field, another account or from another table', async () => {
    const { app, session, account } = await withTokens();
    const { cipher } = testCipher();

    const swaps = [
      // The refresh token where the access token goes.
      { accessToken: account.refreshToken, refreshToken: account.accessToken },
      // A good access token next to the access token copied into the refresh field.
      { accessToken: account.accessToken, refreshToken: account.accessToken },
      // A TOTP secret of the same user, encrypted with the same cipher and user id.
      {
        accessToken: await cipher.encrypt(new Uint8Array([1, 2, 3]), { userId: session.userId }),
        refreshToken: null,
      },
      // Readable JSON that is not a sealed token.
      {
        accessToken: await cipher.encrypt(new TextEncoder().encode('null'), {
          userId: session.userId,
        }),
        refreshToken: null,
      },
    ];

    for (const swap of swaps) {
      await app.store.setTokens('acme', account.subject, {
        ...swap,
        accessTokenExpiresAt: null,
      });

      expect(await app.auth.oauth.providerTokens({ session, provider: 'acme' })).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'token_unreadable',
      });
    }

    // Another provider's token of the same user, same cipher.
    await app.store.link({
      ...account,
      provider: 'other',
      subject: 'o',
    });

    expect(await app.auth.oauth.providerTokens({ session, provider: 'other' })).toMatchObject({
      ok: false,
      reason: 'token_unreadable',
    });
  });
});

describe('refusals before an auto-link', () => {
  it('gives an account a beforeSessionCreate hook refuses no provider link', async () => {
    const app = await oauthApp({
      config: { hooks: { beforeSessionCreate: () => refuse('closed', 'forbidden') } },
    });

    const ada = await app.stores.users.create({
      email: 'ada@example.com' as never,
      passwordHash: 'hash',
    });

    if (!ada) throw new Error('no user');

    await app.stores.users.markEmailVerified(ada.id, 'ada@example.com' as never);
    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ ok: false, code: 'forbidden' });
    expect(await app.store.listByUser(ada.id)).toEqual([]);
    expect(app.mailer.last('provider-linked')).toBeUndefined();
  });

  it('gives a permanently locked account no provider link', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    const locked = vi.spyOn(Throttle.prototype, 'isPermanentlyLocked').mockResolvedValue(true);

    try {
      expect(await app.signIn('s')).toMatchObject({ ok: false, code: 'account_locked' });
    } finally {
      locked.mockRestore();
    }

    expect(await app.store.listByUser(ada.userId)).toEqual([]);
  });

  it('signs a permanently locked account in through no link it already has', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    expect(await app.signIn('s')).toMatchObject({ ok: true });

    const locked = vi.spyOn(Throttle.prototype, 'isPermanentlyLocked').mockResolvedValue(true);

    try {
      expect(await app.signIn('s')).toMatchObject({ ok: false, code: 'account_locked' });
    } finally {
      locked.mockRestore();
    }
  });

  it('issues no session for a new account the lock refuses', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });

    const locked = vi.spyOn(Throttle.prototype, 'isPermanentlyLocked').mockResolvedValue(true);

    try {
      expect(await app.signIn('s')).toMatchObject({ ok: false, code: 'account_locked' });
    } finally {
      locked.mockRestore();
    }
  });

  it('takes back an auto-link when the account signed out everywhere meanwhile', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const link = app.store.link.bind(app.store);

    vi.spyOn(app.store, 'link').mockImplementationOnce(async (account) => {
      const written = await link(account);

      await app.auth.sessions.revokeAll({ session: ada.session, meta: meta() });

      return written;
    });

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'link_raced' });
    expect(await app.store.listByUser(ada.userId)).toEqual([]);
  });
});

describe('a user the core cannot view', () => {
  const unreadable = () =>
    vi
      .spyOn(AuthCore.prototype, 'readOnlyUser')
      .mockReturnValueOnce(fail('forbidden', 'user_not_readable'));

  const quiet = { config: { logger: { warn: vi.fn(), error: vi.fn() } } };

  it('is refused at a sign-in through its link', async () => {
    const app = await oauthApp(quiet);

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    expect(await app.signIn('s')).toMatchObject({ ok: true });

    unreadable();
    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'user_not_readable' });
  });

  it('gains no link by auto-link', async () => {
    const app = await oauthApp(quiet);
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    unreadable();
    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'user_not_readable' });
    expect(await app.store.listByUser(ada.userId)).toEqual([]);
  });

  it('gains no link from a session', async () => {
    const app = await oauthApp(quiet);
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    unreadable();

    expect(await app.link(ada.session, 's')).toMatchObject({
      ok: false,
      reason: 'user_not_readable',
    });

    expect(await app.store.listByUser(ada.userId)).toEqual([]);
  });

  it('gets no hooks or link once verified, at sign-up', async () => {
    const afterRegister = vi.fn();
    const app = await oauthApp({ config: { ...quiet.config, hooks: { afterRegister } } });

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });

    vi.spyOn(AuthCore.prototype, 'readOnlyUser')
      .mockImplementationOnce((user) => frozenUser(user))
      .mockReturnValueOnce(fail('forbidden', 'user_not_readable'));

    expect(await app.signIn('s')).toMatchObject({ ok: false, reason: 'user_not_readable' });
    expect(afterRegister).not.toHaveBeenCalled();
    expect(await app.store.find('acme', 's')).toBeNull();
  });
});

describe('unlink without a password', () => {
  it('counts an empty password hash as no password', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const session = result.value.session.session;
    const credential = await app.stores.users.findCredentialById(session.userId);

    vi.spyOn(app.stores.users, 'findCredentialById').mockResolvedValueOnce(
      credential && { ...credential, passwordHash: '' },
    );

    expect(await app.auth.oauth.unlink({ session, provider: 'acme', meta: meta() })).toMatchObject({
      code: 'last_sign_in_method',
    });
  });
});

describe('the discovery cache', () => {
  const discoveries = (app: Awaited<ReturnType<typeof oauthApp>>) =>
    app.idp.requests.filter((r) => r.url === `${ISSUER}/.well-known/openid-configuration`).length;

  it('shares one discovery fetch between concurrent sign-ins', async () => {
    const app = await oauthApp();

    await Promise.all([app.start(), app.start(), app.start()]);

    expect(discoveries(app)).toBe(1);
  });

  it('remembers a failed discovery for 30 seconds, then tries again', async () => {
    const app = await oauthApp();

    app.idp.tweaks.discovery = (d) => ({ ...d, issuer: 'https://evil.example' });

    const authorize = () => app.auth.oauth.authorize({ provider: 'acme', meta: meta() });

    expect(await authorize()).toMatchObject({ reason: 'provider_unavailable' });
    expect(await authorize()).toMatchObject({ reason: 'provider_unavailable' });
    expect(discoveries(app)).toBe(1);

    app.idp.tweaks.discovery = undefined;
    app.clock.advance(29_000);
    expect(await authorize()).toMatchObject({ reason: 'provider_unavailable' });

    app.clock.advance(1_000);
    expect(await authorize()).toMatchObject({ ok: true });
    expect(discoveries(app)).toBe(2);
  });

  it('remembers a discovery that failed with something other than an Error', async () => {
    let served = 0;

    const app = await oauthApp({
      plugin: {
        http: {
          fetch: async () => {
            served++;

            // A body stream that errors with a plain string.
            return new Response(
              new ReadableStream({
                start(controller) {
                  controller.error('a string');
                },
              }),
            );
          },
        },
      },
    });

    const authorize = () => app.auth.oauth.authorize({ provider: 'acme', meta: meta() });

    expect(await authorize()).toMatchObject({ reason: 'provider_unavailable' });
    expect(await authorize()).toMatchObject({ reason: 'provider_unavailable' });
    expect(served).toBe(1);
  });
});

describe('a changed issuer', () => {
  it('stores the issuer with the account', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    expect(await app.store.find('acme', 's')).toMatchObject({ issuer: ISSUER });
  });

  it('stores no issuer for a provider that names none', async () => {
    const redirectUri = 'https://app.example/auth/callback/plain';

    const plain: OAuthProvider = {
      id: 'plain',
      redirectUri,
      pkce: false,
      async authorizationUrl({ state }) {
        const url = new URL('https://plain.example/authorize');

        url.searchParams.set('state', state);
        url.searchParams.set('redirect_uri', redirectUri);
        url.searchParams.set('response_type', 'code');

        return url;
      },
      async exchange() {
        return {
          subject: 'p',
          email: 'p@example.com',
          emailVerified: true,
          tokens: { accessToken: 'a', refreshToken: null, accessTokenExpiresAt: null },
        };
      },
    };

    const app = await oauthApp({ providers: [plain] });
    const started = await app.auth.oauth.authorize({ provider: 'plain', meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    expect(
      await app.finish({ state: started.value.state, code: 'c' }, app.cookieHeader(started.value), {
        provider: 'plain',
      }),
    ).toMatchObject({ ok: true, value: { kind: 'session' } });

    expect(await app.store.find('plain', 'p')).toMatchObject({ issuer: null });
  });

  it('refuses a sign-in or a link for an account linked under another issuer', async () => {
    const error = vi.fn();
    const app = await oauthApp({ config: { logger: { warn: vi.fn(), error } } });
    const ada = await app.passwordUser('ada@example.com');

    await app.store.link({
      provider: 'acme',
      subject: 's',
      userId: ada.userId,
      issuer: 'https://old-idp.example',
      createdAt: 0,
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ code: 'oauth_failed', reason: 'issuer_changed' });

    // Linked from another account's session: the stored account is still another issuer's.
    const bob = await app.passwordUser('bob@example.com');

    expect(await app.link(bob.session, 's')).toMatchObject({
      code: 'oauth_failed',
      reason: 'issuer_changed',
    });

    expect(error).toHaveBeenCalledWith(
      'oauth: the provider issuer changed since this account was linked; the sign-in is refused',
      { provider: 'acme', userId: ada.userId },
    );
  });

  it('refuses a provider issuer that is not a non-empty string at startup', async () => {
    await expect(
      oauthApp({
        providers: [
          {
            id: 'bad',
            issuer: '',
            redirectUri: 'https://app.example/cb',
            authorizationUrl: () => Promise.resolve(new URL('https://x.example')),
            exchange: () => Promise.reject(new Error('unused')),
          },
        ],
      }),
    ).rejects.toThrow('oauth bad: issuer must be a non-empty string');
  });
});

describe('a challenge after a provider sign-in', () => {
  it('finishes through verifyChallenge with the remember-me the flow started with', async () => {
    const app = await oauthApp({ twoFactor: true });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const first = await app.signIn('s');

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    const secret = await app.enroll(first.value.session.session);
    const result = await app.signIn('s', { returnTo: '/settings', rememberMe: true });

    if (!result.ok || result.value.kind !== 'challenge') throw new Error('no challenge');

    expect(result.value.returnTo).toBe('/settings');

    const passed = await app.auth.twoFactor.verifyChallenge({
      challenge: result.value.challenge,
      proof: { kind: 'totp', code: app.codeFor(secret) },
      meta: meta(),
    });

    expect(passed).toMatchObject({
      ok: true,
      value: {
        session: { session: { userId: first.value.session.session.userId, rememberMe: true } },
      },
    });
  });
});
