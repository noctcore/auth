// Pins what the OAuth authorize and callback paths write to the audit log and
// the logger, the values they pass between the two ends, and the limits on
// what a provider may hand back. Each case fails when one literal, condition
// or operator in the plugin changes.
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { OAuthProvider, ProviderIdentity } from '../../src/plugins/oauth';
import { OAuthError } from '../../src/plugins/oauth';
import { AuthCore } from '../../src/core/auth-core';
import { Throttle } from '../../src/throttle/throttle';
import { meta, oauthApp, type OAuthApp } from './setup';

const TOKENS = { accessToken: 'at', refreshToken: null, accessTokenExpiresAt: null };

/** A provider whose authorization URL and identity the test scripts. */
function scripted(
  id: string,
  script: {
    url?: (input: { state: string; codeVerifier: string }) => Promise<URL> | URL;
    identity?: () => Promise<unknown>;
  } = {},
): OAuthProvider {
  const provider = {
    id,
    redirectUri: `https://app.example/auth/callback/${id}`,
    pkce: false,
    async authorizationUrl(input: { state: string; codeVerifier: string }) {
      if (script.url) return script.url(input);

      const url = new URL(`https://${id}.example/authorize`);

      url.searchParams.set('state', input.state);
      url.searchParams.set('redirect_uri', provider.redirectUri);
      url.searchParams.set('response_type', 'code');

      return url;
    },
    async exchange() {
      if (script.identity) return script.identity() as Promise<ProviderIdentity>;

      return { subject: 's', email: null, emailVerified: false, tokens: TOKENS };
    },
  };

  return provider as unknown as OAuthProvider;
}

async function begin(app: OAuthApp, provider: string) {
  const started = await app.auth.oauth.authorize({ provider, meta: meta() });

  if (!started.ok) throw new Error(started.reason);

  return { state: started.value.state, cookie: app.cookieHeader(started.value) };
}

const events = (app: OAuthApp) => app.audit.events;

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the audit rows of a refused authorize', () => {
  it('names the unknown provider, with no user, and for a link the user', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    await app.auth.oauth.authorize({ provider: 'nope', meta: meta() });

    expect(events(app).at(-1)).toMatchObject({ type: 'oauth.failed', reason: 'unknown_provider' });
    expect(events(app).at(-1)).not.toHaveProperty('userId');

    const link = await app.auth.oauth.authorizeLink({
      session: ada.session,
      provider: 'nope',
      meta: meta(),
    });

    expect(link).toMatchObject({ code: 'oauth_failed', reason: 'unknown_provider' });

    expect(events(app).at(-1)).toMatchObject({
      type: 'oauth.failed',
      reason: 'unknown_provider',
      userId: ada.userId,
    });
  });

  it('writes link_refused rows for an unverified account and an already linked provider', async () => {
    const app = await oauthApp();
    const bob = await app.passwordUser('bob@example.com', false);
    const ada = await app.passwordUser('ada@example.com');

    expect(
      await app.auth.oauth.authorizeLink({ session: bob.session, provider: 'acme', meta: meta() }),
    ).toMatchObject({ ok: false, code: 'email_unverified', reason: 'email_not_verified' });

    expect(events(app).at(-1)).toMatchObject({
      type: 'oauth.link_refused',
      reason: 'email_not_verified',
      userId: bob.userId,
    });

    await app.link(ada.session, 's');
    await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() });

    expect(events(app).at(-1)).toMatchObject({
      type: 'oauth.link_refused',
      reason: 'provider_already_linked',
      userId: ada.userId,
    });
  });

  it('lets a user with another provider linked start a link for this one', async () => {
    const other = scripted('other');
    const app = await oauthApp({ providers: [other] });
    const ada = await app.passwordUser('ada@example.com');

    await app.link(ada.session, 's');

    const started = await app.auth.oauth.authorizeLink({
      session: ada.session,
      provider: 'other',
      meta: meta(),
    });

    expect(started.ok).toBe(true);
  });

  it('logs a provider that cannot build its URL, and one that builds a URL the plugin refuses', async () => {
    const warn = vi.fn();
    const error = vi.fn();

    const broken = scripted('broken', {
      url: () => Promise.reject(new OAuthError('discovery_failed')),
    });

    const wrong = scripted('wrong', { url: () => new URL('https://wrong.example/authorize') });
    const app = await oauthApp({ providers: [broken, wrong], config: { logger: { warn, error } } });

    expect(await app.auth.oauth.authorize({ provider: 'broken', meta: meta() })).toMatchObject({
      reason: 'provider_unavailable',
    });

    expect(warn).toHaveBeenCalledWith('OAuth provider could not build an authorization request', {
      provider: 'broken',
      error: expect.any(String) as string,
    });

    expect(events(app).at(-1)).toMatchObject({
      type: 'oauth.failed',
      reason: 'provider_unavailable',
    });

    expect(await app.auth.oauth.authorize({ provider: 'wrong', meta: meta() })).toMatchObject({
      reason: 'authorization_url_state',
    });

    expect(error).toHaveBeenCalledWith(
      'OAuth provider built an authorization URL the plugin refuses',
      { provider: 'wrong', problem: 'state' },
    );
  });

  it('carries the remember-me choice of the sign-in to its session, and only when asked', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });

    const remembered = await app.signIn('s', { rememberMe: true });

    app.idp.user('t', { email: 'other@example.com', emailVerified: true });

    const plain = await app.signIn('t');

    if (!remembered.ok || remembered.value.kind !== 'session') throw new Error('no session');
    if (!plain.ok || plain.value.kind !== 'session') throw new Error('no session');

    expect(remembered.value.session.session.rememberMe).toBe(true);
    expect(plain.value.session.session.rememberMe).toBe(false);
    expect(plain.value.session.cookie.attributes.maxAge).toBeUndefined();
  });
});

describe('the audit rows and limits of a callback', () => {
  it('refuses a state that is not the one in the cookie', async () => {
    const app = await oauthApp();
    const first = await begin(app, 'acme');
    const second = await begin(app, 'acme');

    expect(await app.finish({ state: second.state, code: 'c' }, first.cookie)).toMatchObject({
      reason: 'state_mismatch',
    });

    const third = await begin(app, 'acme');

    expect(await app.finish({ code: 'c' }, third.cookie)).toMatchObject({
      reason: 'state_mismatch',
    });
  });

  it('writes the reason of each refusal to the audit log', async () => {
    const app = await oauthApp({ providers: [scripted('other')] });

    const run = async (params: Record<string, string>, provider = 'acme') => {
      const { state, cookie } = await begin(app, provider);

      return app.finish({ state, ...params }, cookie, { provider });
    };

    const reasonOf = () => events(app).at(-1);

    // A flow started for one provider, finished at another.
    const started = await begin(app, 'acme');

    expect(
      await app.finish({ state: started.state, code: 'c' }, started.cookie, { provider: 'other' }),
    ).toMatchObject({ code: 'oauth_failed', reason: 'provider_mismatch' });

    expect(reasonOf()).toMatchObject({ type: 'oauth.failed', reason: 'provider_mismatch' });

    expect(await run({})).toMatchObject({ code: 'oauth_failed', reason: 'code_missing' });
    expect(reasonOf()).toMatchObject({ type: 'oauth.failed', reason: 'code_missing' });

    expect(await run({ code: 'c', error: 'access_denied' })).toMatchObject({
      reason: 'provider_error',
    });

    const repeated = await begin(app, 'acme');
    const query = new URLSearchParams({ state: repeated.state, code: 'c' });

    query.append('iss', 'https://idp.example');
    query.append('iss', 'https://idp.example');

    expect(await app.finish(query, repeated.cookie)).toMatchObject({
      code: 'oauth_failed',
      reason: 'issuer_mismatch',
    });

    expect(reasonOf()).toMatchObject({ type: 'oauth.failed', reason: 'issuer_mismatch' });
  });

  it('takes a code of 4096 characters to the provider and refuses 4097', async () => {
    const app = await oauthApp({ providers: [scripted('other')] });

    const run = async (code: string) => {
      const { state, cookie } = await begin(app, 'other');

      return app.finish({ state, code }, cookie, { provider: 'other' });
    };

    expect(await run('c'.repeat(4096))).not.toMatchObject({
      code: 'oauth_failed',
      reason: 'code_missing',
    });

    expect(await run('c'.repeat(4097))).toMatchObject({
      code: 'oauth_failed',
      reason: 'code_missing',
    });
  });

  it('refuses an identity the plugin cannot use and records it', async () => {
    const bad = scripted('bad', { identity: async () => ({ subject: '', tokens: TOKENS }) });
    const app = await oauthApp({ providers: [bad] });
    const { state, cookie } = await begin(app, 'bad');

    expect(await app.finish({ state, code: 'c' }, cookie, { provider: 'bad' })).toMatchObject({
      code: 'oauth_failed',
      reason: 'identity_invalid',
    });

    expect(events(app).at(-1)).toMatchObject({ type: 'oauth.failed', reason: 'identity_invalid' });
  });

  it('takes a provider reason only when it is lower-case letters, digits and underscores, 64 at most', async () => {
    const reasons = ['x_Bad', 'bad_X', `a${'b'.repeat(64)}`, 'b'.repeat(64)];

    const providers = reasons.map((reason, index) =>
      scripted(`p${index}`, { identity: () => Promise.reject(new OAuthError(reason)) }),
    );

    const app = await oauthApp({
      providers,
      config: { logger: { warn: vi.fn(), error: vi.fn() } },
    });

    const seen: string[] = [];

    for (const [index] of reasons.entries()) {
      const { state, cookie } = await begin(app, `p${index}`);
      const result = await app.finish({ state, code: 'c' }, cookie, { provider: `p${index}` });

      seen.push(result.ok ? 'ok' : result.reason);
    }

    expect(seen).toEqual(['exchange_failed', 'exchange_failed', 'exchange_failed', 'b'.repeat(64)]);
  });

  it('logs a failed exchange with the provider and the reason', async () => {
    const warn = vi.fn();

    const fixed = scripted('fixed', {
      identity: () => Promise.reject(new OAuthError('api_status')),
    });

    const app = await oauthApp({
      providers: [fixed],
      config: { logger: { warn, error: vi.fn() } },
    });

    const { state, cookie } = await begin(app, 'fixed');

    await app.finish({ state, code: 'c' }, cookie, { provider: 'fixed' });

    expect(warn).toHaveBeenCalledWith('OAuth code exchange refused', {
      provider: 'fixed',
      reason: 'api_status',
      error: 'OAuthError',
    });
  });

  it('logs a callback that threw with its error', async () => {
    const error = vi.fn();
    const app = await oauthApp({ config: { logger: { warn: vi.fn(), error } } });

    vi.spyOn(app.store, 'find').mockRejectedValueOnce(new Error('database down'));
    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    await app.signIn('s');

    expect(error).toHaveBeenCalledWith('oauth: the callback failed', {
      error: expect.stringContaining('database down') as string,
    });
  });

  it('keys the per-account limit by the hashed provider and subject, and counts each account alone', async () => {
    const app = await oauthApp({ plugin: { perAccount: { limit: 1, window: '1m' } } });
    const hit = vi.spyOn(Throttle.prototype, 'hit');

    app.idp.user('a', { email: 'a@example.com', emailVerified: true });
    app.idp.user('b', { email: 'b@example.com', emailVerified: true });

    expect(await app.signIn('a')).toMatchObject({ ok: true });
    expect(await app.signIn('b')).toMatchObject({ ok: true });

    const keys = hit.mock.calls.map((call) => String(call[0]));

    expect(keys.filter((key) => key.startsWith('oauth-account:'))).toHaveLength(2);
    expect(keys.some((key) => key.includes('acme:a'))).toBe(false);
    expect(new Set(keys.filter((key) => key.startsWith('oauth-account:'))).size).toBe(2);

    const again = await app.signIn('a');

    expect(again).toMatchObject({ ok: false, reason: 'rate_limited:oauth-account' });

    hit.mockRestore();
  });

  it('keeps two sign-ins in flight apart: finishing one does not cancel the other', async () => {
    const app = await oauthApp();

    app.idp.user('a', { email: 'a@example.com', emailVerified: true });
    app.idp.user('b', { email: 'b@example.com', emailVerified: true });

    const first = await app.start();
    const second = await app.start();

    expect(
      await app.finish(app.idp.approve(first.url, 'a'), app.cookieHeader(first)),
    ).toMatchObject({ ok: true });

    expect(
      await app.finish(app.idp.approve(second.url, 'b'), app.cookieHeader(second)),
    ).toMatchObject({ ok: true });
  });

  it('stores the intent, the remember-me flag and empty ids on the state of a sign-in', async () => {
    const app = await oauthApp();

    for (const [rememberMe, flag] of [
      [false, 'no'],
      [true, 'yes'],
    ] as const) {
      const request = await app.start({ rememberMe });
      const state = new URL(request.url).searchParams.get('state') ?? '';
      const redeemed = await app.auth.context.tokens.redeemLink('oauth-state', state);

      expect(redeemed).toMatchObject({
        status: 'valid',
        data: { provider: 'acme', intent: 'login', rememberMe: flag, userId: '', sessionId: '' },
      });
    }
  });

  it('hashes the provider and subject under the oauth-account purpose', async () => {
    const app = await oauthApp();
    const hashed = vi.spyOn(AuthCore.prototype, 'keyedHash');

    app.idp.user('a', { email: 'a@example.com', emailVerified: true });
    await app.signIn('a');

    expect(hashed).toHaveBeenCalledWith('oauth-account', 'acme:a');

    hashed.mockRestore();
  });

  it('keys the per-IP limits by the address, and answers with the wait and one audit row', async () => {
    const app = await oauthApp({ plugin: { perIp: { limit: 1, window: '1m' } } });
    const hit = vi.spyOn(Throttle.prototype, 'hit');

    await app.auth.oauth.authorize({ provider: 'acme', meta: meta() });

    const limited = await app.auth.oauth.authorize({ provider: 'acme', meta: meta() });

    expect(limited).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:oauth-authorize-ip',
    });

    if (limited.ok) throw new Error('expected a refusal');

    expect(limited.retryAfterSeconds).toBeGreaterThan(0);

    expect(String(hit.mock.calls[0]?.[0])).toBe(`oauth-authorize-ip:${meta().ip}`);

    expect(events(app).filter((e) => e.type === 'rate_limit.exceeded')).toEqual([
      expect.objectContaining({ reason: 'oauth-authorize-ip' }),
    ]);

    hit.mockRestore();
  });

  it('keys the limit of a link request by the address too', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const hit = vi.spyOn(Throttle.prototype, 'hit');

    await app.auth.oauth.authorizeLink({ session: ada.session, provider: 'acme', meta: meta() });

    expect(hit.mock.calls.map((call) => String(call[0]))).toContain(
      `oauth-authorize-ip:${meta().ip}`,
    );

    hit.mockRestore();
  });
});
