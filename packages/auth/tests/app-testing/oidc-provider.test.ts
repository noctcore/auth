import { createHash, createPublicKey } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuthConfigError } from '../../src';
import { oauth, oidc, type OAuthFlows } from '../../src/plugins/oauth';
import { unverifiedClaims } from '../../src/plugins/oauth/jwt';
import { codeChallenge } from '../../src/plugins/oauth/token';
import { MemoryProviderAccountStore } from '../../src/testing';
import { testCaptcha, testOidcProvider, type TestOidcProvider } from '../../src/testing-entry';
import { testHelperName } from '../../src/shared/test-helpers';
import { TEST_OIDC_RSA_KEY } from '../../src/app-testing/test-rsa-key';
import { meta, setup } from '../flows/setup';

afterEach(() => {
  vi.unstubAllEnvs();
});

const REDIRECT = 'https://app.example/auth/callback/test-oidc';
const VERIFIER = 'a-pkce-verifier-of-enough-length-for-the-test-0123456789';

/** An authorization URL as the plugin builds it, with `overrides` over its parameters. */
function authorizationUrl(idp: TestOidcProvider, overrides: Record<string, string | null> = {}) {
  const url = new URL(`${idp.issuer}/authorize`);

  const params: Record<string, string | null> = {
    response_type: 'code',
    client_id: idp.clientId,
    redirect_uri: REDIRECT,
    scope: 'openid email',
    state: 'the-state',
    code_challenge_method: 'S256',
    code_challenge: codeChallenge(VERIFIER),
    nonce: 'the-nonce',
    ...overrides,
  };

  for (const [name, value] of Object.entries(params))
    if (value !== null) url.searchParams.set(name, value);

  return url;
}

/** A token request for `code`, as the plugin sends it. */
function tokenRequest(
  idp: TestOidcProvider,
  code: string,
  overrides: { form?: Record<string, string>; authorization?: string | null } = {},
) {
  const authorization =
    overrides.authorization === undefined
      ? `Basic ${btoa(`${idp.clientId}:${idp.clientSecret ?? ''}`)}`
      : overrides.authorization;

  return new Request(`${idp.issuer}/token`, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      ...(authorization === null ? {} : { authorization }),
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT,
      code_verifier: VERIFIER,
      ...overrides.form,
    }),
  });
}

async function exchange(idp: TestOidcProvider, request: Request) {
  const response = await idp.handle(request);

  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

describe('testOidcProvider', () => {
  it('serves discovery and a key set, and 404 for anything else', async () => {
    const idp = testOidcProvider();

    const discovery: unknown = await (
      await idp.fetch(`${idp.issuer}/.well-known/openid-configuration`)
    ).json();

    expect(discovery).toMatchObject({
      issuer: 'https://oidc.test',
      authorization_endpoint: 'https://oidc.test/authorize',
      token_endpoint: 'https://oidc.test/token',
      jwks_uri: 'https://oidc.test/jwks',
      id_token_signing_alg_values_supported: ['RS256'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic'],
      authorization_response_iss_parameter_supported: true,
    });

    const jwks: unknown = await (await idp.fetch(`${idp.issuer}/jwks`)).json();

    expect(jwks).toEqual(await idp.jwks());

    for (const [method, path] of [
      ['GET', '/authorize'],
      ['GET', '/token'],
      ['POST', '/jwks'],
      ['GET', '/elsewhere'],
    ] as const)
      expect((await idp.fetch(`${idp.issuer}${path}`, { method })).status).toBe(404);
  });

  it('signs RS256 by default with the fixed RSA-2048 key, whatever the seed, under its RFC 7638 thumbprint', async () => {
    const one = await testOidcProvider().jwks();
    const other = await testOidcProvider({ seed: 'another seed' }).jwks();
    const [key] = one.keys;

    expect(other).toEqual(one);
    expect(one.keys).toHaveLength(1);

    expect(key).toEqual({
      kty: 'RSA',
      n: TEST_OIDC_RSA_KEY.n,
      e: 'AQAB',
      kid: createHash('sha256')
        .update(`{"e":"${TEST_OIDC_RSA_KEY.e}","kty":"RSA","n":"${TEST_OIDC_RSA_KEY.n}"}`)
        .digest('base64url'),
      use: 'sig',
      alg: 'RS256',
    });

    // The public half of the published key, 2048 bits.
    const publicKey = createPublicKey({ key: { ...TEST_OIDC_RSA_KEY }, format: 'jwk' });

    expect(publicKey.asymmetricKeyDetails).toMatchObject({ modulusLength: 2048 });
  });

  it('with algorithm ES256 derives its key from the seed: the same seed the same key set, another seed another', async () => {
    const one = await testOidcProvider({ algorithm: 'ES256' }).jwks();
    const same = await testOidcProvider({ algorithm: 'ES256', seed: 'noctcore-test-oidc' }).jwks();
    const other = await testOidcProvider({ algorithm: 'ES256', seed: 'another seed' }).jwks();
    const [key] = one.keys;

    expect(same).toEqual(one);
    expect(other.keys[0]?.kid).not.toBe(key?.kid);
    expect(key).toMatchObject({ kty: 'EC', crv: 'P-256', use: 'sig', alg: 'ES256' });

    expect(key?.kid).toBe(
      createHash('sha256')
        .update(`{"crv":"P-256","kty":"EC","x":"${String(key?.x)}","y":"${String(key?.y)}"}`)
        .digest('base64url'),
    );

    const discovery: unknown = await (
      await testOidcProvider({ algorithm: 'ES256' }).fetch(
        'https://oidc.test/.well-known/openid-configuration',
      )
    ).json();

    expect(discovery).toMatchObject({ id_token_signing_alg_values_supported: ['ES256'] });
  });

  it('signs in through the oauth plugin: discovery, the code exchange and the ID token check are the real ones', async () => {
    let now = () => 0;

    const idp = testOidcProvider({
      now: () => now(),
      user: { sub: 'u-1', email: 'sso@example.com', claims: { name: 'Ada' } },
    });

    const plugged = oauth({
      store: new MemoryProviderAccountStore(),
      providers: [idp.provider({ redirectUri: REDIRECT })],
    });

    expect(testHelperName(plugged)).toBe('testOidcProvider');

    const env = setup({ plugins: [plugged] });

    const flows = (env.auth as unknown as { oauth: ReturnType<NonNullable<typeof plugged.flows>> })
      .oauth;

    now = () => env.clock.now();

    const started = await flows.authorize({ provider: 'test-oidc', meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    const cookieHeader = `${started.value.cookie.name}=${started.value.cookie.value}`;
    const params = Object.fromEntries(idp.approve(started.value.url).searchParams);

    expect(params).toMatchObject({ iss: 'https://oidc.test', state: expect.any(String) as string });

    const done = await flows.callback({
      provider: 'test-oidc',
      params,
      cookieHeader,
      session: null,
      meta: meta(),
    });

    expect(done).toMatchObject({ ok: true, value: { kind: 'session' } });

    const user = await env.stores.users.findCredentialByEmail('sso@example.com' as never);

    expect(user).toMatchObject({ email: 'sso@example.com', emailVerified: true });

    // The code is spent: the same callback again is refused.
    expect(
      await flows.callback({
        provider: 'test-oidc',
        params,
        cookieHeader,
        session: null,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false });
  });

  it("signs in through an app's own oidc() given only its issuer, client and fetch, which takes RS256 unless told otherwise", async () => {
    /** A sign-in through `oidc()` as an app configures it, with the plugin's requests sent to `idp`. */
    async function signIn(idp: TestOidcProvider, env: ReturnType<typeof setup>) {
      const flows = (env.auth as unknown as { oauth: OAuthFlows }).oauth;
      const started = await flows.authorize({ provider: 'sso', meta: meta() });

      if (!started.ok) throw new Error(started.reason);

      return flows.callback({
        provider: 'sso',
        params: Object.fromEntries(idp.approve(started.value.url).searchParams),
        cookieHeader: `${started.value.cookie.name}=${started.value.cookie.value}`,
        session: null,
        meta: meta(),
      });
    }

    // The default signs what an unchanged oidc() accepts; ES256 needs the app to allow it.
    for (const [algorithm, allowed, answer] of [
      [undefined, undefined, { ok: true, value: { kind: 'session' } }],
      ['ES256', undefined, { ok: false, code: 'oauth_failed' }],
      ['ES256', ['ES256'], { ok: true, value: { kind: 'session' } }],
    ] as const) {
      let now = () => 0;

      const email =
        `${algorithm ?? 'default'}-${allowed ? 'allowed' : 'unchanged'}@example.com`.toLowerCase();

      const idp = testOidcProvider({
        ...(algorithm ? { algorithm } : {}),
        now: () => now(),
        user: { sub: `u-${email}`, email },
      });

      const env = setup({
        plugins: [
          oauth({
            store: new MemoryProviderAccountStore(),
            providers: [
              oidc({
                id: 'sso',
                issuer: idp.issuer,
                clientId: idp.clientId,
                clientSecret: idp.clientSecret,
                redirectUri: REDIRECT,
                ...(allowed ? { algorithms: allowed } : {}),
              }),
            ],
            http: { fetch: idp.fetch },
          }),
        ],
      });

      now = () => env.clock.now();

      const done = await signIn(idp, env);
      const user = await env.stores.users.findCredentialByEmail(email as never);

      expect(done).toMatchObject(answer);
      expect(user?.emailVerified ?? null).toBe(answer.ok ? true : null);
    }
  });

  it('answers the code exchange with an ID token for the approved person, once', async () => {
    const idp = testOidcProvider({ now: () => Date.UTC(2026, 0, 1) });

    idp.setUser({
      sub: 'u-2',
      email: 'two@example.com',
      emailVerified: false,
      claims: { groups: ['a'] },
    });

    const code = new URL(idp.approve(authorizationUrl(idp))).searchParams.get('code') ?? '';
    const answered = await exchange(idp, tokenRequest(idp, code));

    expect(answered.status).toBe(200);
    expect(answered.body).toMatchObject({ token_type: 'Bearer', expires_in: 3600 });

    expect(unverifiedClaims(String(answered.body['id_token']))).toEqual({
      groups: ['a'],
      iss: 'https://oidc.test',
      sub: 'u-2',
      aud: 'test-client',
      iat: Date.UTC(2026, 0, 1) / 1000,
      exp: Date.UTC(2026, 0, 1) / 1000 + 600,
      nonce: 'the-nonce',
      email: 'two@example.com',
      email_verified: false,
    });

    expect(await exchange(idp, tokenRequest(idp, code))).toEqual({
      status: 400,
      body: { error: 'invalid_grant' },
    });
  });

  it('reads the system clock unless it is given one', async () => {
    const idp = testOidcProvider();
    const code = idp.approve(authorizationUrl(idp)).searchParams.get('code') ?? '';
    const before = Math.floor(Date.now() / 1000);

    const claims = unverifiedClaims(
      String((await exchange(idp, tokenRequest(idp, code))).body['id_token']),
    );

    expect(claims['iat']).toBeGreaterThanOrEqual(before);
    expect(claims['iat']).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));

    expect(claims).toMatchObject({
      sub: 'test-user',
      email: 'test-user@example.test',
      email_verified: true,
    });
  });

  it('approves as the person it is given, and leaves out the email and the nonce when there are none', async () => {
    const idp = testOidcProvider({ now: () => Date.UTC(2026, 0, 1) });

    const callback = idp.approve(authorizationUrl(idp, { nonce: null, state: null }).href, {
      sub: 'no-mail',
    });

    expect(callback.searchParams.has('state')).toBe(false);

    const code = callback.searchParams.get('code') ?? '';

    const claims = unverifiedClaims(
      String((await exchange(idp, tokenRequest(idp, code))).body['id_token']),
    );

    expect(claims).toMatchObject({ sub: 'no-mail' });
    expect(claims).not.toHaveProperty('email');
    expect(claims).not.toHaveProperty('nonce');
  });

  it('refuses an authorization request it would not accept', () => {
    const idp = testOidcProvider();

    for (const [overrides, reason] of [
      [{ response_type: 'token' }, 'response_type must be code'],
      [{ client_id: 'another' }, 'unknown client_id'],
      [{ redirect_uri: null }, 'redirect_uri must be an http or https URL'],
      [{ redirect_uri: 'javascript:alert(1)' }, 'redirect_uri must be an http or https URL'],
      [{ redirect_uri: 'not a url' }, 'redirect_uri must be an http or https URL'],
      [{ scope: 'email' }, 'scope must include openid'],
      [{ scope: null }, 'scope must include openid'],
      [{ code_challenge_method: 'plain' }, 'code_challenge_method must be S256'],
      [{ code_challenge: null }, 'code_challenge is required'],
    ] as const)
      expect(() => idp.approve(authorizationUrl(idp, overrides))).toThrow(
        `testOidcProvider: approve refused: ${reason}`,
      );

    expect(() => idp.approve('https://elsewhere.test/authorize')).toThrow(
      'testOidcProvider: approve refused: not this endpoint',
    );

    const twice = authorizationUrl(idp);

    twice.searchParams.append('client_id', idp.clientId);

    expect(() => idp.approve(twice)).toThrow('unknown client_id');
  });

  it('refuses a token request that is not the one the code was issued for', async () => {
    let now = Date.UTC(2026, 0, 1);
    const idp = testOidcProvider({ now: () => now });
    const code = () => idp.approve(authorizationUrl(idp)).searchParams.get('code') ?? '';

    expect(
      await exchange(idp, tokenRequest(idp, code(), { form: { grant_type: 'refresh_token' } })),
    ).toEqual({
      status: 400,
      body: { error: 'unsupported_grant_type' },
    });

    for (const authorization of [null, 'Basic bm9wZTpub3Bl'])
      expect((await exchange(idp, tokenRequest(idp, code(), { authorization }))).status).toBe(401);

    for (const form of [
      { redirect_uri: 'https://app.example/elsewhere' },
      { code_verifier: 'another-verifier-of-enough-length-for-the-test-01234567' },
      { code: 'garbage' },
      { code: `${code()}x` },
      { code: `${code()}.extra` },
    ])
      expect(await exchange(idp, tokenRequest(idp, code(), { form }))).toEqual({
        status: 400,
        body: { error: 'invalid_grant' },
      });

    // A code is good for one minute.
    const late = code();

    now += 60_000;

    expect((await exchange(idp, tokenRequest(idp, late))).status).toBe(400);

    // A code from a provider with another seed is not this one's.
    const stranger = testOidcProvider({ seed: 'stranger', now: () => now });
    const foreign = stranger.approve(authorizationUrl(stranger)).searchParams.get('code') ?? '';

    expect((await exchange(idp, tokenRequest(idp, foreign))).status).toBe(400);

    // A code for another client of the same seed is refused too.
    const sibling = testOidcProvider({ clientId: 'sibling', now: () => now });
    const siblings = sibling.approve(authorizationUrl(sibling)).searchParams.get('code') ?? '';

    expect((await exchange(idp, tokenRequest(idp, siblings))).status).toBe(400);
  });

  it('as a public client checks the client id in the form instead of a secret', async () => {
    const idp = testOidcProvider({ clientSecret: null, now: () => Date.UTC(2026, 0, 1) });
    const code = () => idp.approve(authorizationUrl(idp)).searchParams.get('code') ?? '';

    const discovery: unknown = await (
      await idp.fetch(`${idp.issuer}/.well-known/openid-configuration`)
    ).json();

    expect(discovery).toMatchObject({ token_endpoint_auth_methods_supported: ['none'] });

    expect(
      (
        await exchange(
          idp,
          tokenRequest(idp, code(), { authorization: null, form: { client_id: idp.clientId } }),
        )
      ).status,
    ).toBe(200);

    expect(
      (
        await exchange(
          idp,
          tokenRequest(idp, code(), { authorization: null, form: { client_id: 'other' } }),
        )
      ).status,
    ).toBe(401);
  });

  it('checks its options, and the person it signs in', () => {
    for (const [options, message] of [
      [{ issuer: 'http://oidc.test' }, 'issuer must be an https URL'],
      [{ issuer: 'nope' }, 'issuer must be an https URL'],
      [{ issuer: 42 }, 'issuer must be an https URL'],
      [{ clientId: '' }, 'clientId must be a non-empty string'],
      [{ clientSecret: '' }, 'clientSecret must be a non-empty string or null'],
      [{ clientSecret: 7 }, 'clientSecret must be a non-empty string or null'],
      [{ seed: '' }, 'seed must be a non-empty string'],
      [{ algorithm: 'HS256' }, 'algorithm must be RS256 or ES256'],
      [{ algorithm: 'rs256' }, 'algorithm must be RS256 or ES256'],
      [{ now: 5 }, 'now must be a function'],
      [{ user: null }, 'user must be an object with a sub'],
      [{ user: { sub: '' } }, 'user.sub must be a string of 1 to 255 characters'],
      [{ user: { sub: 'x'.repeat(256) } }, 'user.sub must be a string of 1 to 255 characters'],
      [{ user: { sub: 's', email: 5 } }, 'user.email must be a string or null'],
      [{ user: { sub: 's', emailVerified: 'yes' } }, 'user.emailVerified must be a boolean'],
      [{ user: { sub: 's', claims: 'x' } }, 'user.claims must be an object'],
      [{ user: { sub: 's', claims: null } }, 'user.claims must be an object'],
      [{ user: { sub: 's', claims: { aud: 'x' } } }, 'user.claims cannot set aud'],
      [
        { user: { sub: 's', claims: { email_verified: true } } },
        'user.claims cannot set email_verified',
      ],
    ] as const)
      expect(() => testOidcProvider(options as never)).toThrow(
        new AuthConfigError(`testOidcProvider: ${message}`),
      );

    const idp = testOidcProvider({
      issuer: 'https://oidc.test/realm/',
      user: { sub: 's', email: null },
    });

    expect(idp.issuer).toBe('https://oidc.test/realm');
    expect(() => idp.setUser({ sub: '' })).toThrow('user.sub must be');

    expect(() => idp.approve(authorizationUrl(idp), { sub: 's', claims: { iss: 'x' } })).toThrow(
      'user.claims cannot set iss',
    );
  });

  it('its provider takes an id and scopes, and is marked as the helper it is', () => {
    const idp = testOidcProvider();
    const provider = idp.provider({ id: 'corp-sso', redirectUri: REDIRECT, scopes: ['openid'] });

    expect(provider).toMatchObject({
      id: 'corp-sso',
      issuer: 'https://oidc.test',
      redirectUri: REDIRECT,
    });

    expect(testHelperName(provider)).toBe('testOidcProvider');

    expect(
      testHelperName(oauth({ store: new MemoryProviderAccountStore(), providers: [provider] })),
    ).toBe('testOidcProvider');

    expect(testHelperName(testCaptcha())).toBe('testCaptcha');
  });

  it('refuses every request once NODE_ENV says production', async () => {
    const idp = testOidcProvider();

    vi.stubEnv('NODE_ENV', 'production');

    await expect(idp.fetch(`${idp.issuer}/jwks`)).rejects.toThrow(
      /testOidcProvider refused to run/u,
    );

    expect(() => idp.approve(authorizationUrl(idp))).toThrow(/testOidcProvider refused to run/u);
  });
});

describe('testCaptcha', () => {
  it('records each check without the token, and refuses an empty token option', async () => {
    const captcha = testCaptcha();

    await captcha.verify('wrong', { door: 'register' });
    await captcha.verify(captcha.token, { door: 'password-reset' });

    expect(captcha.checks).toEqual([
      { door: 'register', verdict: 'reject' },
      { door: 'password-reset', verdict: 'pass' },
    ]);

    for (const token of ['', 5])
      expect(() => testCaptcha({ token: token as never })).toThrow(
        'testCaptcha: token must be a non-empty string',
      );
  });
});
