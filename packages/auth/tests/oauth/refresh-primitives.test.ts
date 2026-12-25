// The pieces a provider token refresh is built from: the RFC 6749 `error`
// code a refused token request carries, the refresh grant itself, each named
// provider's `refresh`, and the refresh claim in the counter store.
import { describe, expect, it } from 'vitest';

import { Throttle } from '../../src';
import {
  discord,
  entraId,
  github,
  google,
  OAuthError,
  oidc,
  refreshTokens,
  TOKEN_ERROR_CODES,
  type OAuthProvider,
} from '../../src/plugins/oauth';
import { createHttp, type OAuthHttp } from '../../src/plugins/oauth/http';
import { manualClock, MemoryCounterStore } from '../../src/testing';
import { ISSUER, REDIRECT_URI } from './fixture-idp';

const NOW = Date.UTC(2026, 0, 1);

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** The OAuthError a promise rejects with. */
async function refusal(promise: Promise<unknown>): Promise<OAuthError> {
  const outcome = await promise.then(
    () => null,
    (error: unknown) => error,
  );

  if (!(outcome instanceof OAuthError))
    throw new Error(`expected an OAuthError, got ${String(outcome)}`);

  return outcome;
}

describe('a refused token request', () => {
  const client = (response: () => Response, maxResponseBytes = 256) =>
    createHttp({ fetch: async () => response(), timeoutMs: 1000, maxResponseBytes });

  it.each(TOKEN_ERROR_CODES.map((code) => [code]))(
    'carries the RFC 6749 error %s of a 400 or 401, the reason still the status',
    async (code) => {
      for (const status of [400, 401]) {
        const error = await refusal(
          client(() => json({ error: code, error_description: 'secret text' }, status)).postForm(
            'https://idp.example/token',
            new URLSearchParams(),
          ),
        );

        expect(error.reason).toBe(`status_${status}`);
        expect(error.tokenError).toBe(code);
        expect(error.message).toBe(`status_${status}`);
      }
    },
  );

  it.each([
    ['an error the RFC does not define', () => json({ error: 'bad_refresh_token' }, 400)],
    ['an error that is not a string', () => json({ error: ['invalid_grant'] }, 400)],
    ['a body that is not JSON', () => new Response('invalid_grant', { status: 400 })],
    ['a JSON array', () => json(['invalid_grant'], 400)],
    ['a JSON null', () => json(null, 400)],
    ['a JSON string', () => json('invalid_grant', 400)],
    ['a body over the cap', () => json({ error: 'invalid_grant', pad: 'x'.repeat(400) }, 400)],
    ['another status', () => json({ error: 'invalid_grant' }, 403)],
  ])('carries no error code for %s', async (_, response) => {
    const error = await refusal(
      client(response).postForm('https://idp.example/token', new URLSearchParams()),
    );

    expect(error.reason).toMatch(/^status_/u);
    expect(error.tokenError).toBeNull();
  });

  it('reads no error code from a GET', async () => {
    const error = await refusal(
      client(() => json({ error: 'invalid_grant' }, 400)).getJson('https://idp.example/x'),
    );

    expect(error).toMatchObject({ reason: 'status_400', tokenError: null });
  });
});

describe('refreshTokens', () => {
  const recorded = (answer: () => Promise<Record<string, unknown>>) => {
    const calls: Array<{ url: string; form: URLSearchParams; headers: Record<string, string> }> =
      [];

    const http: OAuthHttp = {
      getJson: () => Promise.reject(new Error('unused')),
      getJsonList: () => Promise.reject(new Error('unused')),
      postForm: async (url, form, headers = {}) => {
        calls.push({ url, form, headers });

        return answer();
      },
    };

    return { http, calls };
  };

  const input = {
    tokenEndpoint: 'https://idp.example/token',
    clientId: 'id with space',
    clientSecret: 'p@ss:word',
    refreshToken: 'rt-0',
    now: NOW,
  };

  it('sends the refresh grant with form-encoded Basic credentials, and reads a rotated token', async () => {
    const { http, calls } = recorded(async () => ({
      access_token: 'at-1',
      refresh_token: 'rt-1',
      token_type: 'Bearer',
      expires_in: 60,
      id_token: 'ignored',
    }));

    expect(await refreshTokens(http, input)).toEqual({
      accessToken: 'at-1',
      refreshToken: 'rt-1',
      accessTokenExpiresAt: NOW + 60_000,
    });

    expect(calls[0]?.url).toBe('https://idp.example/token');

    expect(Object.fromEntries(calls[0]?.form ?? [])).toEqual({
      grant_type: 'refresh_token',
      refresh_token: 'rt-0',
    });

    expect(calls[0]?.headers['authorization']).toBe(`Basic ${btoa('id+with+space:p%40ss%3Aword')}`);
  });

  it('sends client_id in the body for a public client, and answers a null refresh token when none came back', async () => {
    const { http, calls } = recorded(async () => ({ access_token: 'at-1', token_type: 'bearer' }));

    expect(await refreshTokens(http, { ...input, clientSecret: null })).toEqual({
      accessToken: 'at-1',
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    expect(calls[0]?.form.get('client_id')).toBe('id with space');
    expect(calls[0]?.headers['authorization']).toBeUndefined();
  });

  it('throws invalid_grant for a refused grant on a 400 or 401, or in a 200', async () => {
    const thrown = (tokenError: OAuthError['tokenError'], status = 'status_400') =>
      recorded(() => Promise.reject(new OAuthError(status, tokenError))).http;

    expect(await refusal(refreshTokens(thrown('invalid_grant'), input))).toMatchObject({
      reason: 'invalid_grant',
      tokenError: 'invalid_grant',
      cause: { reason: 'status_400', tokenError: 'invalid_grant' },
    });

    expect(
      await refusal(refreshTokens(thrown('invalid_grant', 'status_401'), input)),
    ).toMatchObject({ reason: 'invalid_grant' });

    expect(
      await refusal(refreshTokens(recorded(async () => ({ error: 'invalid_grant' })).http, input)),
    ).toMatchObject({ reason: 'invalid_grant' });
  });

  it('throws invalid_grant for a provider code named in revokedErrors, in a 200 only', async () => {
    const answered = recorded(async () => ({ error: 'bad_refresh_token' })).http;

    expect(
      await refusal(refreshTokens(answered, { ...input, revokedErrors: ['bad_refresh_token'] })),
    ).toMatchObject({ reason: 'invalid_grant' });

    expect(await refusal(refreshTokens(answered, input))).toMatchObject({
      reason: 'token_response',
    });
  });

  it('throws every other failure as it is', async () => {
    for (const tokenError of ['invalid_client', 'invalid_request', null] as const) {
      const http = recorded(() => Promise.reject(new OAuthError('status_400', tokenError))).http;

      expect(await refusal(refreshTokens(http, input))).toMatchObject({
        reason: 'status_400',
        tokenError,
      });
    }

    const down = recorded(() => Promise.reject(new OAuthError('unreachable'))).http;

    expect(await refusal(refreshTokens(down, input))).toMatchObject({ reason: 'unreachable' });

    expect(
      await refusal(
        refreshTokens(
          recorded(async () => ({ access_token: 'at', token_type: 'mac' })).http,
          input,
        ),
      ),
    ).toMatchObject({ reason: 'token_type' });
  });
});

describe('each named provider refreshes at its own token endpoint', () => {
  const CLIENT = { clientId: 'named-client', clientSecret: 'named-secret' };
  const BASIC = `Basic ${btoa('named-client:named-secret')}`;

  /** A provider's context whose fetch records every request and answers with `answer`. */
  function context(answer: (request: Request) => Response) {
    const requests: Array<{ url: string; form: URLSearchParams; authorization: string | null }> =
      [];

    const fetch: typeof globalThis.fetch = async (input, init) => {
      const request = new Request(input, init);

      if (request.method === 'POST')
        requests.push({
          url: request.url,
          form: new URLSearchParams(await request.clone().text()),
          authorization: request.headers.get('authorization'),
        });

      return answer(request);
    };

    return {
      requests,
      context: {
        http: createHttp({ fetch, timeoutMs: 1000, maxResponseBytes: 4096 }),
        now: () => NOW,
      },
    };
  }

  const discovery = (issuer: string) => ({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/jwks`,
  });

  const rotated = {
    access_token: 'at-1',
    refresh_token: 'rt-1',
    token_type: 'Bearer',
    expires_in: 60,
  };

  const refreshWith = (provider: OAuthProvider, ctx: ReturnType<typeof context>['context']) => {
    if (!provider.refresh) throw new Error(`${provider.id} has no refresh`);

    return provider.refresh({ refreshToken: 'rt-0' }, ctx);
  };

  it('oidc: the token endpoint of its discovery document', async () => {
    const { requests, context: ctx } = context((request) =>
      request.method === 'GET' ? json(discovery(ISSUER)) : json(rotated),
    );

    const provider = oidc({ id: 'acme', issuer: ISSUER, ...CLIENT, redirectUri: REDIRECT_URI });

    expect(await refreshWith(provider, ctx)).toEqual({
      accessToken: 'at-1',
      refreshToken: 'rt-1',
      accessTokenExpiresAt: NOW + 60_000,
    });

    expect(requests).toEqual([
      {
        url: `${ISSUER}/token`,
        form: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'rt-0' }),
        authorization: BASIC,
      },
    ]);
  });

  it("google: Google's token endpoint, keeping the refresh token Google does not rotate", async () => {
    const issuer = 'https://accounts.google.com';

    const { requests, context: ctx } = context((request) =>
      request.method === 'GET'
        ? json({ ...discovery(issuer), token_endpoint: 'https://oauth2.googleapis.com/token' })
        : json({ access_token: 'at-1', token_type: 'Bearer', expires_in: 3599 }),
    );

    const provider = google({ ...CLIENT, redirectUri: 'https://app.example/auth/callback/google' });

    expect(await refreshWith(provider, ctx)).toEqual({
      accessToken: 'at-1',
      refreshToken: null,
      accessTokenExpiresAt: NOW + 3_599_000,
    });

    expect(requests.map((request) => request.url)).toEqual(['https://oauth2.googleapis.com/token']);
  });

  it('github: its access token endpoint, reading bad_refresh_token in a 200 as revoked', async () => {
    const { requests, context: ctx } = context(() => json(rotated));
    const provider = github({ ...CLIENT, redirectUri: 'https://app.example/auth/callback/github' });

    expect(await refreshWith(provider, ctx)).toMatchObject({ refreshToken: 'rt-1' });

    expect(requests[0]).toMatchObject({
      url: 'https://github.com/login/oauth/access_token',
      authorization: BASIC,
    });

    const refused = context(() =>
      json({
        error: 'bad_refresh_token',
        error_description: 'The refresh token passed is incorrect or expired.',
      }),
    );

    expect(await refusal(refreshWith(provider, refused.context))).toMatchObject({
      reason: 'invalid_grant',
    });
  });

  it('discord: its token endpoint, reading invalid_grant on a 400 as revoked', async () => {
    const { requests, context: ctx } = context(() => json(rotated));

    const provider = discord({
      ...CLIENT,
      redirectUri: 'https://app.example/auth/callback/discord',
    });

    expect(await refreshWith(provider, ctx)).toMatchObject({ refreshToken: 'rt-1' });

    expect(requests[0]).toMatchObject({
      url: 'https://discord.com/api/oauth2/token',
      authorization: BASIC,
    });

    const refused = context(() => json({ error: 'invalid_grant' }, 400));

    expect(await refusal(refreshWith(provider, refused.context))).toMatchObject({
      reason: 'invalid_grant',
    });
  });

  it("entraId: the configured tenant's v2.0 token endpoint", async () => {
    const tenant = '11111111-2222-4333-8444-555555555555';
    const { requests, context: ctx } = context(() => json(rotated));

    const provider = entraId({
      ...CLIENT,
      tenant,
      redirectUri: 'https://app.example/auth/callback/microsoft',
    });

    expect(await refreshWith(provider, ctx)).toMatchObject({ refreshToken: 'rt-1' });

    expect(requests).toEqual([
      {
        url: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
        form: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'rt-0' }),
        authorization: BASIC,
      },
    ]);
  });
});

describe('the refresh claim in the counter store', () => {
  const throttle = () => {
    const clock = manualClock(NOW);

    return { clock, throttle: new Throttle(new MemoryCounterStore(clock), clock) };
  };

  it('goes to the first caller only, until it is released', async () => {
    const { throttle: t } = throttle();

    expect(await t.claimProviderRefresh('a', 20_000)).toEqual({
      claimed: true,
      until: NOW + 20_000,
    });

    expect(await t.claimProviderRefresh('a', 20_000)).toEqual({
      claimed: false,
      until: NOW + 20_000,
    });

    expect(await t.claimProviderRefresh('b', 20_000)).toMatchObject({ claimed: true });
    expect(await t.providerRefreshHeld('a')).toBe(true);

    await t.releaseProviderRefresh('a', NOW + 20_000);

    expect(await t.providerRefreshHeld('a')).toBe(false);
    expect(await t.providerRefreshHeld('b')).toBe(true);
    expect(await t.claimProviderRefresh('a', 20_000)).toMatchObject({ claimed: true });
  });

  it('lapses on its own, and a release after it lapsed leaves the next claim alone', async () => {
    const { clock, throttle: t } = throttle();

    await t.claimProviderRefresh('a', 20_000);
    clock.advance(20_000);

    expect(await t.providerRefreshHeld('a')).toBe(false);

    const next = await t.claimProviderRefresh('a', 20_000);

    expect(next.claimed).toBe(true);

    await t.releaseProviderRefresh('a', NOW + 20_000);

    expect(await t.providerRefreshHeld('a')).toBe(true);
  });
});
