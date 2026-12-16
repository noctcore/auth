import { describe, expect, it, vi } from 'vitest';
import { refuse } from '../../src';
import { OAuthError, type OAuthProvider, type ProviderIdentity } from '../../src/plugins/oauth';
import { Throttle } from '../../src/throttle/throttle';
import { changed } from '../flows/email-change-support';
import { testCipher } from '../two-factor/setup';
import { ISSUER, REDIRECT_URI } from './fixture-idp';
import { meta, oauthApp, type OAuthApp } from './setup';

const TOKENS = { accessToken: 'at', refreshToken: null, accessTokenExpiresAt: null };

/**
 * A provider whose answers the test decides: a correct authorization URL
 * (or what `url` returns), and `identity` (or a throw) from the exchange.
 */
function scripted(
  id: string,
  script: {
    url?: (input: { state: string; codeVerifier: string }) => Promise<URL>;
    identity?: () => Promise<unknown>;
  } = {},
): OAuthProvider & { exchanges: number } {
  const provider = {
    id,
    redirectUri: `https://app.example/auth/callback/${id}`,
    pkce: false,
    exchanges: 0,
    async authorizationUrl(input: { state: string; codeVerifier: string }) {
      if (script.url) return script.url(input);

      const url = new URL(`https://${id}.example/authorize`);

      url.searchParams.set('state', input.state);
      url.searchParams.set('redirect_uri', provider.redirectUri);
      url.searchParams.set('response_type', 'code');

      return url;
    },
    async exchange() {
      provider.exchanges++;

      if (script.identity) return script.identity() as Promise<ProviderIdentity>;

      return { subject: 's', email: null, emailVerified: false, tokens: TOKENS };
    },
  };

  return provider;
}

/** Starts at `provider` and hands back the state and the cookie header. */
async function begin(app: OAuthApp, provider: string) {
  const started = await app.auth.oauth.authorize({ provider, meta: meta() });

  if (!started.ok) throw new Error(started.reason);

  return { state: started.value.state, cookie: app.cookieHeader(started.value) };
}

describe('oauth authorize', () => {
  it('returns the provider URL, a state cookie bound to the browser, and the PKCE verifier', async () => {
    const app = await oauthApp();
    const result = await app.auth.oauth.authorize({ provider: 'acme', meta: meta() });

    if (!result.ok) throw new Error(result.reason);

    const url = new URL(result.value.url);

    expect(url.origin + url.pathname).toBe('https://idp.example/authorize');
    expect(url.searchParams.get('state')).toBe(result.value.state);
    expect(url.searchParams.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('nonce')).toMatch(/^[0-9a-f]{64}$/u);
    expect(url.searchParams.get('scope')).toBe('openid email');
    expect(result.value.codeVerifier).toMatch(/^[0-9a-f]{64}$/u);

    expect(result.value.cookie).toEqual({
      name: '__Host-oauth-state',
      value: `${result.value.state}.${result.value.codeVerifier}.${url.searchParams.get('nonce')}`,
      attributes: { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: 600 },
    });

    expect(app.auth.oauth.stateCookieName()).toBe('__Host-oauth-state');
  });

  it('refuses an unknown provider, or a provider id that is not a string', async () => {
    const app = await oauthApp();

    expect(await app.auth.oauth.authorize({ provider: 'nope', meta: meta() })).toEqual({
      ok: false,
      code: 'oauth_failed',
      reason: 'unknown_provider',
    });

    expect(await app.auth.oauth.authorize({ provider: 7 as never, meta: meta() })).toMatchObject({
      reason: 'unknown_provider',
    });
  });

  it('limits authorization requests per IP', async () => {
    const app = await oauthApp({ plugin: { perIp: { limit: 1, window: '1m' } } });

    await app.start();

    expect(await app.auth.oauth.authorize({ provider: 'acme', meta: meta() })).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:oauth-authorize-ip',
    });

    expect(await app.auth.oauth.authorize({ provider: 'acme', meta: meta() })).toMatchObject({
      code: 'rate_limited',
    });

    // One audit row per window, not one per refusal.
    expect(app.audit.events.filter((e) => e.type === 'rate_limit.exceeded')).toHaveLength(1);
  });

  it('refuses when the provider cannot build the URL, and spends the state it made', async () => {
    const broken = scripted('broken', { url: () => Promise.reject(new Error('down')) });
    const app = await oauthApp({ providers: [broken] });

    expect(await app.auth.oauth.authorize({ provider: 'broken', meta: meta() })).toMatchObject({
      code: 'oauth_failed',
      reason: 'provider_unavailable',
    });
  });

  it('refuses a provider URL without the state, the redirect_uri or the challenge', async () => {
    const plain = scripted('plain', {
      url: async () => new URL('https://plain.example/authorize?state=other'),
    });

    const app = await oauthApp({ providers: [plain] });

    expect(await app.auth.oauth.authorize({ provider: 'plain', meta: meta() })).toMatchObject({
      code: 'oauth_failed',
      reason: 'authorization_url_state',
    });
  });

  it('keeps only an allowed return path, else the fallback', async () => {
    const app = await oauthApp();

    app.idp.user('s1', { email: 'a@example.com', emailVerified: true });
    app.idp.user('s2', { email: 'b@example.com', emailVerified: true });

    expect(await app.signIn('s1', { returnTo: 'https://evil.example/' })).toMatchObject({
      value: { returnTo: '/' },
    });

    expect(await app.signIn('s2', { returnTo: '/settings?tab=1' })).toMatchObject({
      value: { returnTo: '/settings?tab=1' },
    });
  });
});

describe('oauth callback', () => {
  it('refuses without a state cookie, and always hands back the blank cookie', async () => {
    const app = await oauthApp();
    const request = await app.start();
    const result = await app.finish(app.idp.approve(request.url, 's'), null);

    expect(result).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'state_cookie_missing',
    });

    expect(result.clearStateCookie).toMatchObject({
      name: '__Host-oauth-state',
      value: '',
      attributes: { maxAge: 0 },
    });
  });

  it('refuses a state that differs from the cookie, and spends the flow', async () => {
    const app = await oauthApp();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.set('state', 'f'.repeat(64));

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      reason: 'state_mismatch',
    });

    params.set('state', request.state);

    const replayed = await app.finish(params, app.cookieHeader(request));

    // Spent: the store either still knows the hash as consumed or has dropped it.
    expect(['state_consumed', 'state_unknown']).toContain(!replayed.ok && replayed.reason);
  });

  it('refuses a repeated state or code parameter', async () => {
    const app = await oauthApp();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.append('state', request.state);

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      reason: 'state_mismatch',
    });

    const second = await app.start();
    const again = app.idp.approve(second.url, 's');

    again.append('code', 'other');

    expect(await app.finish(again, app.cookieHeader(second))).toMatchObject({
      reason: 'code_missing',
    });
  });

  it('refuses an expired flow and an unknown one', async () => {
    const app = await oauthApp();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    app.clock.advance(10 * 60_000);

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      reason: 'state_expired',
    });

    const forged = `${'a'.repeat(64)}.${'b'.repeat(64)}.${'c'.repeat(64)}`;

    expect(
      await app.finish({ state: 'a'.repeat(64), code: 'x' }, `__Host-oauth-state=${forged}`),
    ).toMatchObject({ reason: 'state_unknown' });
  });

  // A callback at another provider than the flow started at: A197.
  it('finishes each flow at the provider it started at, with two providers set up', async () => {
    const other = scripted('other', {
      identity: async () => ({
        subject: 'o',
        email: 'other@example.com',
        emailVerified: true,
        tokens: TOKENS,
      }),
    });

    const app = await oauthApp({ providers: [other] });

    app.idp.user('s', { email: 'acme@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ ok: true, value: { kind: 'session' } });

    const { state, cookie } = await begin(app, 'other');

    expect(await app.finish({ state, code: 'c' }, cookie, { provider: 'other' })).toMatchObject({
      ok: true,
      value: { kind: 'session' },
    });

    expect(other.exchanges).toBe(1);
  });

  it('ends the flow on an error from the provider', async () => {
    const app = await oauthApp();
    const request = await app.start();

    expect(
      await app.finish({ state: request.state, error: 'access_denied' }, app.cookieHeader(request)),
    ).toMatchObject({ code: 'oauth_failed', reason: 'provider_error' });
  });

  it('refuses a missing, empty, oversized or non-string code', async () => {
    const app = await oauthApp();

    for (const code of [undefined, '', 'x'.repeat(4097), ['a', 'b']]) {
      const request = await app.start();
      const params: Record<string, unknown> = { state: request.state };

      if (code !== undefined) params['code'] = code;

      expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
        reason: 'code_missing',
      });
    }
  });

  it('refuses a repeated iss parameter, and a foreign one', async () => {
    const app = await oauthApp();
    const request = await app.start();
    const params = app.idp.approve(request.url, 's');

    params.append('iss', 'https://idp.example');
    params.append('iss', 'https://idp.example');

    expect(await app.finish(params, app.cookieHeader(request))).toMatchObject({
      reason: 'issuer_mismatch',
    });

    const second = await app.start();
    const foreign = app.idp.approve(second.url, 's');

    foreign.set('iss', 'https://evil.example');

    expect(await app.finish(foreign, app.cookieHeader(second))).toMatchObject({
      reason: 'response_issuer',
    });
  });

  it('logs an exchange failure by name and never shows provider text', async () => {
    const warn = vi.fn();

    const said = scripted('said', {
      identity: () => Promise.reject(new OAuthError('Provider Said: <b>no</b>')),
    });

    const threw = scripted('threw', {
      identity: () => Promise.reject(new TypeError('secret detail')),
    });

    // A provider that rejects with something other than an Error, on purpose.
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
    const raw = scripted('raw', { identity: () => Promise.reject('a string') });

    const fixed = scripted('fixed', {
      identity: () => Promise.reject(new OAuthError('api_status')),
    });

    const app = await oauthApp({
      providers: [said, threw, raw, fixed],
      config: {
        logger: { warn, error: () => undefined },
      },
    });

    const run = async (provider: string) => {
      const { state, cookie } = await begin(app, provider);

      return app.finish({ state, code: 'c' }, cookie, { provider });
    };

    expect(await run('said')).toMatchObject({ reason: 'exchange_failed' });
    expect(await run('threw')).toMatchObject({ reason: 'exchange_failed' });
    expect(await run('raw')).toMatchObject({ reason: 'exchange_failed' });
    expect(await run('fixed')).toMatchObject({ reason: 'api_status' });

    expect(warn.mock.calls.map((call) => (call[1] as { error: string }).error)).toEqual([
      'OAuthError',
      'TypeError',
      'string',
      'OAuthError',
    ]);

    expect(JSON.stringify(warn.mock.calls)).not.toContain('secret detail');
  });

  it('refuses an identity the provider got wrong', async () => {
    const bad = [
      null,
      { subject: '', email: null, emailVerified: true, tokens: TOKENS },
      { subject: 'x'.repeat(256), email: null, emailVerified: true, tokens: TOKENS },
      { subject: 's', email: null, emailVerified: true, tokens: null },
      { subject: 's', email: null, emailVerified: true, tokens: { ...TOKENS, accessToken: '' } },
      { subject: 's', email: null, emailVerified: true, tokens: { ...TOKENS, refreshToken: 5 } },
      {
        subject: 's',
        email: null,
        emailVerified: true,
        tokens: { ...TOKENS, accessTokenExpiresAt: 'soon' },
      },
    ];

    let i = 0;

    const sloppy = scripted('sloppy', { identity: async () => bad[i++] });
    const app = await oauthApp({ providers: [sloppy] });

    for (let n = 0; n < bad.length; n++) {
      const { state, cookie } = await begin(app, 'sloppy');

      expect(await app.finish({ state, code: 'c' }, cookie, { provider: 'sloppy' })).toMatchObject({
        reason: 'identity_invalid',
      });
    }
  });

  it('limits callbacks per provider account, from every IP', async () => {
    const app = await oauthApp({ plugin: { perAccount: { limit: 1, window: '1m' } } });

    app.idp.user('s', { email: 'a@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ ok: true });

    expect(await app.signIn('s')).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:oauth-account',
    });
  });

  it('limits callbacks per IP', async () => {
    const app = await oauthApp({ plugin: { perIp: { limit: 1, window: '1m' } } });

    expect(await app.finish({}, null)).toMatchObject({ reason: 'state_cookie_missing' });
    expect(await app.finish({}, null)).toMatchObject({ reason: 'rate_limited:oauth-callback-ip' });
  });
});

describe('oauth sign-in', () => {
  it('creates a verified passwordless account for a new verified address, then finds it by subject', async () => {
    const app = await oauthApp();
    const afterRegister = vi.fn();

    app.idp.user('s', { email: 'New@Example.com', emailVerified: true });

    const first = await app.signIn('s', { rememberMe: true });

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    const user = await app.stores.users.findCredentialById(first.value.session.session.userId);

    expect(user).toMatchObject({
      email: 'new@example.com',
      emailVerified: true,
      passwordHash: null,
    });

    expect(first.value.session.cookie.attributes.maxAge).toBeGreaterThan(0);

    expect(app.audit.events.map((e) => e.type)).toEqual(
      expect.arrayContaining(['oauth.linked', 'register.created', 'login.success']),
    );

    // The provider now says another address: the subject still names the same account.
    app.idp.user('s', { email: 'other@example.com', emailVerified: true });

    const second = await app.signIn('s');

    expect(second).toMatchObject({ ok: true, value: { kind: 'session', created: false } });

    expect(
      second.ok && second.value.kind === 'session' && second.value.session.session.userId,
    ).toBe(user?.id);

    expect(afterRegister).not.toHaveBeenCalled();
  });

  it('runs the afterRegister hooks for a new account', async () => {
    const afterRegister = vi.fn();
    const app = await oauthApp({ config: { hooks: { afterRegister } } });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    await app.signIn('s');

    expect(afterRegister).toHaveBeenCalledTimes(1);
  });

  it('refuses an identity without an address, or with one the provider does not vouch for', async () => {
    const app = await oauthApp();

    app.idp.user('none', {});
    app.idp.user('unverified', { email: 'u@example.com', emailVerified: false });
    app.idp.user('stringly', { email: 'v@example.com', emailVerified: 'true' });
    app.idp.user('junk', { email: 'not an address', emailVerified: true });

    expect(await app.signIn('none')).toMatchObject({
      code: 'oauth_failed',
      reason: 'provider_email_missing',
    });

    expect(await app.signIn('junk')).toMatchObject({ reason: 'provider_email_missing' });
    expect(await app.signIn('unverified')).toMatchObject({ reason: 'provider_email_unverified' });
    expect(await app.signIn('stringly')).toMatchObject({ reason: 'provider_email_unverified' });
  });

  it('refuses an address held for an email change revert', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    await changed(app, ada.session, 'ada.new@example.com');
    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({
      code: 'oauth_link_required',
      reason: 'address_held',
    });
  });

  it('refuses when the account appears between the lookup and the create', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'race@example.com', emailVerified: true });
    vi.spyOn(app.stores.users, 'create').mockResolvedValueOnce(null);

    expect(await app.signIn('s')).toMatchObject({
      code: 'oauth_link_required',
      reason: 'email_taken',
    });
  });

  it('keeps a new account unverified when the store refuses or fails the mark', async () => {
    const error = vi.fn();

    const app = await oauthApp({
      config: {
        logger: { warn: () => undefined, error },
      },
    });

    app.idp.user('a', { email: 'a@example.com', emailVerified: true });
    app.idp.user('b', { email: 'b@example.com', emailVerified: true });

    const mark = vi.spyOn(app.stores.users, 'markEmailVerified');

    mark.mockResolvedValueOnce(false);

    const a = await app.signIn('a');

    mark.mockRejectedValueOnce(new Error('db down'));

    const b = await app.signIn('b');

    for (const result of [a, b]) {
      if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

      expect(
        (await app.stores.users.findById(result.value.session.session.userId))?.emailVerified,
      ).toBe(false);
    }

    expect(error).toHaveBeenCalledWith(
      'Marking a provider-verified address verified failed',
      expect.anything(),
    );
  });

  it('refuses when the subject is linked by a concurrent sign-up first', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.signIn('s')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });
  });

  it('refuses a linked account whose user is gone', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    await app.store.link({
      provider: 'acme',
      subject: 's',
      userId: 'ghost',
      issuer: ISSUER,
      createdAt: 0,
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    expect(await app.signIn('s')).toMatchObject({ code: 'oauth_failed', reason: 'user_missing' });
  });

  it('refuses a permanently locked account', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });
    await app.signIn('s');

    const locked = vi.spyOn(Throttle.prototype, 'isPermanentlyLocked').mockResolvedValue(true);

    try {
      expect(await app.signIn('s')).toMatchObject({
        code: 'account_locked',
        reason: 'permanently_locked',
      });
    } finally {
      locked.mockRestore();
    }
  });

  it('returns a challenge when a loginChallenge hook asks for one, and refuses before it when a hook does', async () => {
    let refuseNext = false;

    const app = await oauthApp({
      config: {
        hooks: {
          loginChallenge: ({ user }) =>
            user.email === 'skip@example.com' ? null : { challenge: 'c1', methods: ['totp'] },
          beforeSessionCreate: ({ beforeChallenge }) =>
            refuseNext && beforeChallenge ? refuse('blocked', 'forbidden') : undefined,
        },
      },
    });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });
    app.idp.user('k', { email: 'skip@example.com', emailVerified: true });

    expect(await app.signIn('s', { returnTo: '/settings' })).toMatchObject({
      ok: true,
      value: { kind: 'challenge', challenge: 'c1', methods: ['totp'], returnTo: '/settings' },
    });

    expect(await app.signIn('k')).toMatchObject({ ok: true, value: { kind: 'session' } });

    refuseNext = true;

    expect(await app.signIn('s')).toMatchObject({ code: 'forbidden', reason: 'blocked' });
  });

  it('passes on a refusal of the session itself', async () => {
    const app = await oauthApp({
      config: {
        hooks: {
          beforeSessionCreate: ({ via }) =>
            via === 'oauth' ? refuse('no_oauth', 'forbidden') : undefined,
        },
      },
    });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ code: 'forbidden', reason: 'no_oauth' });
  });
});

describe('oauth auto-link', () => {
  it('links a verified address to the verified account that has it', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    const result = await app.signIn('s');

    expect(
      result.ok && result.value.kind === 'session' && result.value.session.session.userId,
    ).toBe(ada.userId);

    expect(await app.store.find('acme', 's')).toMatchObject({ userId: ada.userId });
  });

  it('refuses with autoLink off, an unverified local address, a second factor, or a provider already linked', async () => {
    const off = await oauthApp({ plugin: { autoLink: false } });

    await off.passwordUser('ada@example.com');
    off.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await off.signIn('s')).toMatchObject({
      code: 'oauth_link_required',
      reason: 'auto_link_off',
    });

    const unverified = await oauthApp();

    await unverified.passwordUser('ada@example.com', false);
    unverified.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await unverified.signIn('s')).toMatchObject({ reason: 'local_email_unverified' });

    const factor = await oauthApp({ config: { hooks: { secondFactorActive: () => true } } });

    await factor.passwordUser('ada@example.com');
    factor.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await factor.signIn('s')).toMatchObject({ reason: 'second_factor_active' });

    const linked = await oauthApp();
    const ada = await linked.passwordUser('ada@example.com');

    expect(await linked.link(ada.session, 'first')).toMatchObject({ ok: true });

    linked.idp.user('second', { email: 'ada@example.com', emailVerified: true });

    expect(await linked.signIn('second')).toMatchObject({ reason: 'provider_already_linked' });
    expect(linked.audit.events.filter((e) => e.type === 'oauth.link_refused')).toHaveLength(1);
  });

  it('counts a secondFactorActive hook that throws as a second factor, and one answering false as none', async () => {
    const error = vi.fn();

    const app = await oauthApp({
      config: {
        hooks: {
          secondFactorActive: [() => false, () => Promise.reject(new Error('down'))] as never,
        },
        logger: { warn: () => undefined, error },
      },
    });

    await app.passwordUser('ada@example.com');
    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    expect(await app.signIn('s')).toMatchObject({ reason: 'second_factor_active' });

    expect(error).toHaveBeenCalledWith(
      'A secondFactorActive hook threw; counting it as a second factor',
      expect.anything(),
    );
  });

  it('refuses when a concurrent link wins', async () => {
    const app = await oauthApp();

    await app.passwordUser('ada@example.com');
    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.signIn('s')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });
  });
});

describe('oauth link from a session', () => {
  it('links the provider to the signed-in account, whatever address the provider says', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'someone-else@example.com', emailVerified: false });

    expect(await app.link(ada.session, 's')).toMatchObject({
      ok: true,
      value: { kind: 'linked', provider: 'acme', returnTo: '/' },
    });

    expect(await app.store.find('acme', 's')).toMatchObject({ userId: ada.userId });
  });

  it('refuses to start for an unknown provider, a stale session, an unverified account or a provider already linked', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const bob = await app.passwordUser('bob@example.com', false);

    expect(
      await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'nope', meta: meta() }),
    ).toMatchObject({
      reason: 'unknown_provider',
    });

    expect(
      await app.auth.oauth.authorizeLink({ session: bob.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'email_unverified',
      reason: 'email_not_verified',
    });

    await app.link(ada.session, 's');

    expect(
      await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'provider_already_linked',
    });

    app.clock.advance(11 * 60_000);

    expect(
      await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'fresh_auth_required',
    });
  });

  it('refuses to start when the session user is gone', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    vi.spyOn(app.stores.users, 'findById').mockResolvedValueOnce(null);

    expect(
      await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'session_expired',
      reason: 'user_missing',
    });
  });

  it('is limited per IP like a sign-in', async () => {
    const app = await oauthApp({ plugin: { perIp: { limit: 1, window: '1m' } } });
    const ada = await app.passwordUser('ada@example.com');

    await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() });

    expect(
      await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'rate_limited',
    });
  });

  it('finishes only in the session that started it, still fresh', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const bob = await app.passwordUser('bob@example.com');

    const run = async (session: typeof ada.session | null, advance = 0) => {
      app.clock.advance(advance);

      const started = await app.auth.oauth.authorizeLink({
        session: ada.session,
        provider: 'acme',
        meta: meta(),
      });

      if (!started.ok) throw new Error(started.reason);

      app.clock.advance(advance);

      return app.finish(app.idp.approve(started.value.url, 's'), app.cookieHeader(started.value), {
        session,
      });
    };

    expect(await run(null)).toMatchObject({
      code: 'session_expired',
      reason: 'link_session_mismatch',
    });

    expect(await run(bob.session)).toMatchObject({ reason: 'link_session_mismatch' });

    expect(await run({ ...ada.session, userId: bob.userId })).toMatchObject({
      reason: 'link_session_mismatch',
    });

    expect(await run(ada.session, 5 * 60_000 + 1000)).toMatchObject({
      code: 'fresh_auth_required',
    });
  });

  it('refuses at the callback when the account is gone or became unverified', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const findById = vi.spyOn(app.stores.users, 'findById');

    const started = async () => {
      const result = await app.auth.oauth.authorizeLink({
        session: ada.session,
        provider: 'acme',
        meta: meta(),
      });

      if (!result.ok) throw new Error(result.reason);

      return result.value;
    };

    const first = await started();

    findById.mockResolvedValueOnce(null);

    expect(
      await app.finish(app.idp.approve(first.url, 's'), app.cookieHeader(first), {
        session: ada.session,
      }),
    ).toMatchObject({ code: 'session_expired', reason: 'user_missing' });

    const second = await started();

    findById.mockResolvedValueOnce({ id: ada.userId, email: ada.email, emailVerified: false });

    expect(
      await app.finish(app.idp.approve(second.url, 's'), app.cookieHeader(second), {
        session: ada.session,
      }),
    ).toMatchObject({ code: 'email_unverified', reason: 'email_not_verified' });
  });

  it('answers linked again for the same subject, and refuses a subject another account holds', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const bob = await app.passwordUser('bob@example.com');

    await app.link(ada.session, 's');

    // A second flow started before the first finished.
    const findAccounts = vi.spyOn(app.store, 'listByUser').mockResolvedValueOnce([]);

    expect(await app.link(ada.session, 's')).toMatchObject({ ok: true, value: { kind: 'linked' } });

    findAccounts.mockRestore();

    expect(await app.link(bob.session, 's')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'subject_linked_elsewhere',
    });

    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.link(bob.session, 'fresh')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });
  });
});

describe('oauth unlink and accounts', () => {
  it('lists linked providers without tokens, and unlinks with fresh authentication', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    await app.link(ada.session, 's');

    expect(await app.auth.oauth.accounts(ada.session)).toEqual({
      ok: true,
      value: [{ provider: 'acme', createdAt: app.clock.now() }],
    });

    expect(
      await app.auth.oauth.unlink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toEqual({
      ok: true,
      value: undefined,
    });

    expect(
      await app.auth.oauth.unlink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'forbidden',
      reason: 'not_linked',
    });

    expect(app.audit.events.filter((e) => e.type === 'oauth.unlinked')).toHaveLength(1);
  });

  it('keeps the last sign-in method of a passwordless account', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const session = result.value.session.session;

    expect(await app.auth.oauth.unlink({ session, provider: 'acme', meta: meta() })).toMatchObject({
      code: 'last_sign_in_method',
    });
  });

  it('refuses a stale session, a missing user and a session that is not live', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    vi.spyOn(app.stores.users, 'findCredentialById').mockResolvedValueOnce(null);

    expect(
      await app.auth.oauth.unlink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      reason: 'user_missing',
    });

    app.clock.advance(11 * 60_000);

    expect(
      await app.auth.oauth.unlink({ session: ada.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({
      code: 'fresh_auth_required',
    });

    await app.auth.logout({ token: ada.token, meta: meta() });

    expect(await app.auth.oauth.accounts(ada.session)).toMatchObject({ code: 'session_expired' });

    expect(
      await app.auth.oauth.providerTokens({ session: ada.session, provider: 'acme' }),
    ).toMatchObject({
      code: 'session_expired',
    });
  });
});

describe('oauth provider tokens', () => {
  it('keeps nothing by default', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    await app.link(ada.session, 's');

    expect(await app.store.find('acme', 's')).toMatchObject({
      accessToken: null,
      refreshToken: null,
    });

    expect(await app.auth.oauth.providerTokens({ session: ada.session, provider: 'acme' })).toEqual(
      {
        ok: true,
        value: null,
      },
    );
  });

  it('keeps them encrypted for the user, refreshes them on sign-in, and decrypts them for the session', async () => {
    const { cipher } = testCipher();
    const app = await oauthApp({ plugin: { tokens: { cipher } } });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const first = await app.signIn('s');

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    const stored = await app.store.find('acme', 's');

    expect(stored?.accessToken).toMatch(/^sealed:/u);
    expect(stored?.accessTokenExpiresAt).toBe(app.clock.now() + 3_600_000);

    app.clock.advance(1000);
    app.idp.tweaks.tokenResponse = ({ refresh_token: _refresh, ...body }) => body;

    await app.signIn('s');

    const session = first.value.session.session;

    expect(await app.auth.oauth.providerTokens({ session, provider: 'acme' })).toEqual({
      ok: true,
      value: {
        accessToken: 'access-s',
        refreshToken: null,
        accessTokenExpiresAt: app.clock.now() + 3_600_000,
      },
    });

    app.idp.tweaks.tokenResponse = undefined;
    await app.signIn('s');

    expect(await app.auth.oauth.providerTokens({ session, provider: 'acme' })).toMatchObject({
      value: { refreshToken: 'refresh-s' },
    });

    expect(await app.auth.oauth.providerTokens({ session, provider: 'other' })).toEqual({
      ok: true,
      value: null,
    });
  });
});

describe('oauth plugin', () => {
  it('allows one instance per createAuth', async () => {
    const app = await oauthApp();
    const { oauth } = await import('../../src/plugins/oauth');
    const plugin = oauth({ store: app.store, providers: [app.provider] });
    const flows = plugin.flows as (context: unknown) => unknown;

    flows({});

    expect(() => flows({})).toThrow('oauth: one plugin instance per createAuth');
  });
});

describe('oauth unlink of a provider id a database cannot hold', () => {
  it('answers not_linked for a NUL or a lone surrogate without asking the store', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const unlink = vi.spyOn(app.store, 'unlink');

    for (const provider of ['acme\u0000', 'acme\uD800'])
      expect(await app.auth.oauth.unlink({ session: ada.session, provider, meta: meta() })).toEqual(
        {
          ok: false,
          code: 'forbidden',
          reason: 'not_linked',
        },
      );

    expect(unlink).not.toHaveBeenCalled();
  });
});
