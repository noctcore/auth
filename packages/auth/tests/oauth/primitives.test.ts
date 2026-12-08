import { encodeBase64urlNoPadding } from '@oslojs/encoding';
import { describe, expect, it } from 'vitest';
import { MemoryProviderAccountStore } from '../../src/testing';
import {
  codeChallenge,
  exchangeCode,
  oauth,
  OAuthError,
  oidc,
  verifyIdToken,
  type IdTokenAlgorithm,
  type Jwk,
  type OAuthOptions,
  type OAuthProvider,
  type VerifyIdTokenInput,
} from '../../src/plugins/oauth';
import { createHttp, type OAuthHttp } from '../../src/plugins/oauth/http';
import { authorizationUrlProblem } from '../../src/plugins/oauth/provider';
import { safeReturnPath } from '../../src/plugins/oauth/return-to';
import { readStateCookie } from '../../src/plugins/oauth/state';
import { CLIENT_ID, ISSUER, REDIRECT_URI, rsaKey, signRs256 } from './fixture-idp';

const NOW = Date.UTC(2026, 0, 1);
const encoder = new TextEncoder();

/** A fetch that answers every request with `response()`. */
const answering =
  (response: () => Response | Promise<Response>): typeof fetch =>
  async () =>
    response();

const http = (fetch: typeof globalThis.fetch, maxResponseBytes = 64) =>
  createHttp({ fetch, timeoutMs: 1000, maxResponseBytes });

async function reason(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof OAuthError) return error.reason;

    throw error;
  }

  throw new Error('expected a refusal');
}

describe('oauth http client', () => {
  it('refuses a plain-http URL before sending anything', async () => {
    let sent = 0;

    const client = http(async () => {
      sent++;

      return new Response('{}');
    });

    expect(await reason(client.getJson('http://idp.example/x'))).toBe('not_https');
    expect(await reason(client.getJson('not a url'))).toBe('not_https');
    expect(sent).toBe(0);
  });

  it('refuses redirects and sets a timeout on every request', async () => {
    let init: RequestInit | undefined;

    const client = http(async (_url, given) => {
      init = given;

      return new Response('{"a":1}');
    });

    expect(await client.getJson('https://idp.example/x', { 'x-extra': '1' })).toEqual({ a: 1 });
    expect(init?.redirect).toBe('error');
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    expect(init?.headers).toEqual({ accept: 'application/json', 'x-extra': '1' });

    await client.postForm('https://idp.example/t', new URLSearchParams({ a: 'b c' }));

    expect(init).toMatchObject({ method: 'POST', body: 'a=b+c' });
  });

  it('answers an unreachable host, a non-200 status, and a body that is not a JSON object with fixed reasons', async () => {
    expect(
      await reason(
        http(() => Promise.reject(new Error('ECONNREFUSED'))).getJson('https://a.example'),
      ),
    ).toBe('unreachable');

    expect(
      await reason(
        http(answering(() => new Response('{"error":"x"}', { status: 400 }))).getJson(
          'https://a.example',
        ),
      ),
    ).toBe('status_400');

    expect(
      await reason(
        http(answering(() => new Response(null, { status: 204 }))).getJson('https://a.example'),
      ),
    ).toBe('status_204');

    for (const body of ['nope', '[1]', 'null', '"s"'])
      expect(
        await reason(http(answering(() => new Response(body))).getJson('https://a.example')),
      ).toBe('invalid_json');
  });

  it('caps the body by its declared length and as it streams', async () => {
    const big = 'x'.repeat(65);

    expect(
      await reason(
        http(
          answering(() => new Response(`"${big}"`, { headers: { 'content-length': '67' } })),
        ).getJson('https://a.example'),
      ),
    ).toBe('response_too_large');

    const stream = () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(encoder.encode(`{"a":"${'y'.repeat(40)}`));
            controller.enqueue(encoder.encode(`${'y'.repeat(40)}"}`));
            controller.close();
          },
        }),
      );

    expect(await reason(http(answering(stream)).getJson('https://a.example'))).toBe(
      'response_too_large',
    );

    expect(await http(answering(stream), 1000).getJson('https://a.example')).toEqual({
      a: 'y'.repeat(80),
    });
  });

  it('reads a JSON array through getJsonList only, under the same rules', async () => {
    let init: RequestInit | undefined;

    const client = http(async (_url, given) => {
      init = given;

      return new Response('[{"a":1}]');
    });

    expect(await client.getJsonList('https://a.example/list', { 'x-extra': '1' })).toEqual([
      { a: 1 },
    ]);

    expect(init).toMatchObject({ method: 'GET', redirect: 'error' });
    expect(init?.headers).toEqual({ accept: 'application/json', 'x-extra': '1' });
    expect(await reason(client.getJsonList('http://a.example/list'))).toBe('not_https');

    for (const body of ['{"a":1}', 'nope', 'null', '"s"'])
      expect(
        await reason(http(answering(() => new Response(body))).getJsonList('https://a.example')),
      ).toBe('invalid_json');

    expect(
      await reason(
        http(answering(() => new Response('[]', { status: 403 }))).getJsonList('https://a.example'),
      ),
    ).toBe('status_403');

    expect(
      await reason(
        http(answering(() => new Response(`[${'1,'.repeat(40)}1]`))).getJsonList(
          'https://a.example',
        ),
      ),
    ).toBe('response_too_large');
  });

  it('reads a 200 without a body as empty, which is not JSON', async () => {
    const empty = new Response(null, { status: 200 });

    expect(await reason(http(answering(() => empty)).getJson('https://a.example'))).toBe(
      'invalid_json',
    );
  });
});

describe('oauth code exchange', () => {
  const recorded = (body: Record<string, unknown>) => {
    const calls: Array<{ url: string; form: URLSearchParams; headers: Record<string, string> }> =
      [];

    const client: OAuthHttp = {
      getJson: () => Promise.reject(new Error('unused')),
      getJsonList: () => Promise.reject(new Error('unused')),
      postForm: async (url, form, headers = {}) => {
        calls.push({ url, form, headers });

        return body;
      },
    };

    return { client, calls };
  };

  const input = {
    tokenEndpoint: 'https://idp.example/token',
    clientId: 'id with space',
    clientSecret: 'p@ss:word',
    redirectUri: REDIRECT_URI,
    code: 'the-code',
    codeVerifier: 'verifier',
    now: NOW,
  };

  it('sends the code, the verifier and form-encoded Basic credentials', async () => {
    const { client, calls } = recorded({
      access_token: 'at',
      token_type: 'bearer',
      expires_in: 60,
      id_token: 'jwt',
    });

    expect(await exchangeCode(client, input)).toEqual({
      tokens: { accessToken: 'at', refreshToken: null, accessTokenExpiresAt: NOW + 60_000 },
      idToken: 'jwt',
    });

    expect(Object.fromEntries(calls[0]?.form ?? [])).toEqual({
      grant_type: 'authorization_code',
      code: 'the-code',
      redirect_uri: REDIRECT_URI,
      code_verifier: 'verifier',
    });

    expect(calls[0]?.headers['authorization']).toBe(`Basic ${btoa('id+with+space:p%40ss%3Aword')}`);
  });

  it('sends client_id in the body for a public client, and no verifier without PKCE', async () => {
    const { client, calls } = recorded({
      access_token: 'at',
      token_type: 'Bearer',
      refresh_token: 'rt',
    });

    expect(
      await exchangeCode(client, { ...input, clientSecret: null, codeVerifier: null }),
    ).toEqual({
      tokens: { accessToken: 'at', refreshToken: 'rt', accessTokenExpiresAt: null },
      idToken: null,
    });

    expect(calls[0]?.form.get('client_id')).toBe('id with space');
    expect(calls[0]?.form.has('code_verifier')).toBe(false);
    expect(calls[0]?.headers['authorization']).toBeUndefined();
  });

  it('ignores an expires_in that is not a positive number', async () => {
    for (const expires_in of ['60', 0, -5, Number.NaN]) {
      const { client } = recorded({ access_token: 'at', token_type: 'Bearer', expires_in });

      expect((await exchangeCode(client, input)).tokens.accessTokenExpiresAt).toBeNull();
    }
  });

  it('refuses a token type other than bearer, and a response without an access token', async () => {
    expect(
      await reason(exchangeCode(recorded({ access_token: 'at', token_type: 'mac' }).client, input)),
    ).toBe('token_type');

    expect(await reason(exchangeCode(recorded({ token_type: 'bearer' }).client, input))).toBe(
      'token_response',
    );

    expect(await reason(exchangeCode(recorded({ access_token: 'at' }).client, input))).toBe(
      'token_response',
    );
  });

  it('computes the S256 challenge of RFC 7636 appendix B', () => {
    expect(codeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });
});

describe('oauth ID token verification', () => {
  const claims = (extra: Record<string, unknown> = {}) => ({
    iss: ISSUER,
    sub: 'subject-1',
    aud: CLIENT_ID,
    iat: NOW / 1000,
    exp: NOW / 1000 + 600,
    nonce: 'n'.repeat(64),
    ...extra,
  });

  async function verify(
    token: string,
    extra: Partial<VerifyIdTokenInput> & { keySets?: Array<readonly Jwk[]> } = {},
  ) {
    const { jwk } = await rsaKey();
    const sets = extra.keySets ?? [[jwk]];
    const asked: boolean[] = [];

    const result = verifyIdToken({
      token,
      keys: async (refresh) => {
        asked.push(refresh);

        return sets[Math.min(asked.length - 1, sets.length - 1)] ?? [];
      },
      issuer: ISSUER,
      clientId: CLIENT_ID,
      nonce: 'n'.repeat(64),
      algorithms: ['RS256'],
      now: NOW,
      ...extra,
    });

    return { result, asked };
  }

  const signed = async (
    extra: Record<string, unknown> = {},
    header: Record<string, unknown> = {},
  ) => {
    const { privateKey } = await rsaKey();

    return signRs256(privateKey, { alg: 'RS256', kid: 'k1', ...header }, claims(extra));
  };

  it('accepts a token signed by the key set, with every claim right', async () => {
    const { result } = await verify(await signed({ email: 'a@example.com' }));

    expect(await result).toMatchObject({ sub: 'subject-1', email: 'a@example.com' });
  });

  it('refuses a malformed token', async () => {
    const good = await signed();
    const [h, p] = good.split('.');

    for (const token of [
      'a.b',
      'a.b.c.d',
      `!!.${p}.x`,
      `${encodeBase64urlNoPadding(encoder.encode('[1]'))}.${p}.x`,
    ]) {
      expect(await reason((await verify(token)).result)).toBe('id_token_malformed');
    }

    expect(await reason((await verify(`${h}.${p}.@@`)).result)).toBe('id_token_malformed');

    const badPayload = `${h}.${encodeBase64urlNoPadding(encoder.encode('nope'))}`;
    const { privateKey } = await rsaKey();

    const signature = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        privateKey,
        encoder.encode(badPayload),
      ),
    );

    expect(
      await reason((await verify(`${badPayload}.${encodeBase64urlNoPadding(signature)}`)).result),
    ).toBe('id_token_malformed');
  });

  it('refuses an algorithm not allowed, none, HS256 and a crit header', async () => {
    expect(await reason((await verify(await signed({}, { alg: 'none' }))).result)).toBe(
      'id_token_algorithm',
    );

    expect(
      await reason(
        (
          await verify(await signed({}, { alg: 'HS256' }), {
            algorithms: ['HS256' as IdTokenAlgorithm],
          })
        ).result,
      ),
    ).toBe('id_token_algorithm');

    expect(await reason((await verify(await signed({}, { alg: 7 }))).result)).toBe(
      'id_token_algorithm',
    );

    expect(await reason((await verify(await signed(), { algorithms: ['ES256'] })).result)).toBe(
      'id_token_algorithm',
    );

    expect(await reason((await verify(await signed({}, { crit: ['exp'] }))).result)).toBe(
      'id_token_crit',
    );
  });

  it('picks the key by kid, type, use and alg, and fetches the set again once for an unknown kid', async () => {
    const { jwk } = await rsaKey();
    const { jwk: other } = await rsaKey('k2');

    const rotated = await verify(await signed(), { keySets: [[other], [other, jwk]] });

    expect(await rotated.result).toMatchObject({ sub: 'subject-1' });
    expect(rotated.asked).toEqual([false, true]);

    const unknown = await verify(await signed(), { keySets: [[other]] });

    expect(await reason(unknown.result)).toBe('id_token_key_unknown');
    expect(unknown.asked).toEqual([false, true]);

    for (const key of [
      { ...jwk, kty: 'EC' },
      { ...jwk, use: 'enc' },
      { ...jwk, alg: 'RS512' },
    ])
      expect(await reason((await verify(await signed(), { keySets: [[key]] })).result)).toBe(
        'id_token_key_unknown',
      );
  });

  it('needs exactly one candidate key for a token without kid', async () => {
    const { jwk } = await rsaKey();
    const { jwk: other } = await rsaKey('k2');
    const token = await signed({}, { kid: undefined });

    expect(await (await verify(token, { keySets: [[jwk]] })).result).toMatchObject({
      sub: 'subject-1',
    });

    expect(await reason((await verify(token, { keySets: [[jwk, other]] })).result)).toBe(
      'id_token_key_ambiguous',
    );
  });

  it('refuses a bad signature, another key, and a key that cannot be imported', async () => {
    const { jwk } = await rsaKey();
    const { privateKey: wrongKey } = await rsaKey('k2');
    const forged = await signRs256(wrongKey, { alg: 'RS256', kid: 'k1' }, claims());

    expect(await reason((await verify(forged)).result)).toBe('id_token_signature');

    expect(
      await reason((await verify(await signed(), { keySets: [[{ ...jwk, n: 'AQAB' }]] })).result),
    ).toBe('id_token_signature');

    // A key WebCrypto refuses to import (no modulus) counts as a bad signature.
    expect(
      await reason((await verify(await signed(), { keySets: [[{ ...jwk, n: 5 }]] })).result),
    ).toBe('id_token_signature');

    // A tampered payload under the original signature.
    const [h, , s] = (await signed()).split('.');

    const tampered = encodeBase64urlNoPadding(
      encoder.encode(JSON.stringify(claims({ sub: 'admin' }))),
    );

    expect(await reason((await verify(`${h}.${tampered}.${s}`)).result)).toBe('id_token_signature');
  });

  it('never imports private members of a published key', async () => {
    const { jwk } = await rsaKey();

    const { result } = await verify(await signed(), {
      keySets: [[{ ...jwk, d: 'secret', p: 'x', key_ops: ['sign'], ext: false } as Jwk]],
    });

    expect(await result).toMatchObject({ sub: 'subject-1' });
  });

  it('checks iss, aud, azp, exp, iat, nbf, nonce and sub', async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ iss: 'https://evil.example' }, 'id_token_issuer'],
      [{ aud: 'someone-else' }, 'id_token_audience'],
      [{ aud: [CLIENT_ID, 'other'] }, 'id_token_audience'],
      [{ aud: [CLIENT_ID, 'other'], azp: 'other' }, 'id_token_audience'],
      [{ azp: 'other' }, 'id_token_audience'],
      [{ exp: NOW / 1000 }, 'id_token_expired'],
      [{ exp: '9999999999' }, 'id_token_expired'],
      [{ iat: undefined }, 'id_token_issued_at'],
      [{ iat: NOW / 1000 + 61 }, 'id_token_issued_at'],
      [{ nbf: NOW / 1000 + 61 }, 'id_token_not_yet_valid'],
      [{ nbf: 'soon' }, 'id_token_not_yet_valid'],
      [{ nonce: 'm'.repeat(64) }, 'id_token_nonce'],
      [{ nonce: undefined }, 'id_token_nonce'],
      [{ sub: '' }, 'id_token_subject'],
      [{ sub: 5 }, 'id_token_subject'],
      [{ sub: 'x'.repeat(256) }, 'id_token_subject'],
    ];

    for (const [extra, expected] of cases)
      expect(await reason((await verify(await signed(extra))).result), JSON.stringify(extra)).toBe(
        expected,
      );

    for (const extra of [
      { aud: [CLIENT_ID, 'other'], azp: CLIENT_ID },
      { azp: CLIENT_ID },
      { aud: [CLIENT_ID] },
      { iat: NOW / 1000 + 60, nbf: NOW / 1000 + 60 },
    ])
      expect(await (await verify(await signed(extra))).result).toMatchObject({ sub: 'subject-1' });
  });

  it('verifies ES256, PS256 and EdDSA tokens with their own key types', async () => {
    const algorithms: Array<
      [
        IdTokenAlgorithm,
        RsaHashedKeyGenParams | EcKeyGenParams | Algorithm,
        AlgorithmIdentifier | EcdsaParams | RsaPssParams,
      ]
    > = [
      ['ES256', { name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', hash: 'SHA-256' }],
      ['ES384', { name: 'ECDSA', namedCurve: 'P-384' }, { name: 'ECDSA', hash: 'SHA-384' }],
      [
        'PS256',
        {
          name: 'RSA-PSS',
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: 'SHA-256',
        },
        { name: 'RSA-PSS', saltLength: 32 },
      ],
      ['EdDSA', { name: 'Ed25519' }, { name: 'Ed25519' }],
    ];

    const curved: Array<{ alg: IdTokenAlgorithm; token: string; jwk: Jwk }> = [];

    for (const [alg, generate, sign] of algorithms) {
      const pair = (await crypto.subtle.generateKey(generate, true, [
        'sign',
        'verify',
      ])) as CryptoKeyPair;

      const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'x' };
      const data = `${encodeBase64urlNoPadding(encoder.encode(JSON.stringify({ alg, kid: 'x' })))}.${encodeBase64urlNoPadding(encoder.encode(JSON.stringify(claims())))}`;

      const signature = new Uint8Array(
        await crypto.subtle.sign(sign, pair.privateKey, encoder.encode(data)),
      );

      const token = `${data}.${encodeBase64urlNoPadding(signature)}`;

      expect(
        await (
          await verify(token, { algorithms: [alg], keySets: [[jwk as Jwk]] })
        ).result,
        alg,
      ).toMatchObject({
        sub: 'subject-1',
      });

      if (jwk.crv) curved.push({ alg, token, jwk: jwk as Jwk });
    }

    // The right type but the wrong curve is not a candidate.
    for (const { alg, token, jwk } of curved)
      expect(
        await reason(
          (await verify(token, { algorithms: [alg], keySets: [[{ ...jwk, crv: 'P-521' }]] }))
            .result,
        ),
        alg,
      ).toBe('id_token_key_unknown');
  });
});

describe('oauth provider URL check', () => {
  const provider: OAuthProvider = {
    id: 'p',
    redirectUri: REDIRECT_URI,
    authorizationUrl: () => Promise.reject(new Error('unused')),
    exchange: () => Promise.reject(new Error('unused')),
  };

  const input = { state: 's'.repeat(64), codeVerifier: 'v'.repeat(64), nonce: 'n'.repeat(64) };

  const url = (params: Record<string, string>, base = 'https://p.example/authorize') => {
    const built = new URL(base);

    for (const [k, v] of Object.entries(params)) built.searchParams.append(k, v);

    return built;
  };

  const good = {
    state: input.state,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    code_challenge_method: 'S256',
    code_challenge: codeChallenge(input.codeVerifier),
  };

  it('accepts a URL with the state, the redirect_uri, a code response and the S256 challenge', () => {
    expect(authorizationUrlProblem(url(good), provider, input)).toBeNull();

    expect(
      authorizationUrlProblem(
        url({ ...good, code_challenge_method: 'plain' }),
        { ...provider, pkce: false },
        input,
      ),
    ).toBeNull();
  });

  it('names what is wrong', () => {
    expect(authorizationUrlProblem('https://p.example', provider, input)).toBe('not_https');

    expect(authorizationUrlProblem(url(good, 'http://p.example/a'), provider, input)).toBe(
      'not_https',
    );

    expect(authorizationUrlProblem(url({ ...good, state: 'x' }), provider, input)).toBe('state');

    expect(
      authorizationUrlProblem(
        url({ ...good, redirect_uri: 'https://evil.example/cb' }),
        provider,
        input,
      ),
    ).toBe('redirect_uri');

    expect(authorizationUrlProblem(url({ ...good, response_type: 'token' }), provider, input)).toBe(
      'response_type',
    );

    expect(
      authorizationUrlProblem(url({ ...good, code_challenge_method: 'plain' }), provider, input),
    ).toBe('pkce');

    expect(authorizationUrlProblem(url({ ...good, code_challenge: 'x' }), provider, input)).toBe(
      'pkce',
    );

    const twice = url(good);

    twice.searchParams.append('redirect_uri', 'https://evil.example/cb');

    expect(authorizationUrlProblem(twice, provider, input)).toBe('redirect_uri');
  });
});

describe('oauth return path', () => {
  const allowed = ['/app/', '/settings'];

  it('keeps an allowed app-relative path, normalised', () => {
    expect(safeReturnPath('/settings', allowed)).toBe('/settings');
    expect(safeReturnPath('/app/a/../b?x=1#frag', allowed)).toBe('/app/b?x=1');
  });

  it('refuses everything else', () => {
    for (const candidate of [
      null,
      7,
      'https://evil.example',
      '//evil.example',
      '/\\evil.example',
      '/\tevil',
      '/..//evil.example',
      '/settings/x',
      '/settingsx',
      `/${'a'.repeat(1024)}`,
      'settings',
    ])
      expect(safeReturnPath(candidate, allowed), String(candidate)).toBeNull();
  });
});

describe('oauth state cookie', () => {
  const config = { secure: true };
  const part = 'a'.repeat(64);

  it('reads three token-shaped parts and nothing else', () => {
    expect(readStateCookie(config, `__Host-oauth-state=${part}.${part}.${part}`)).toEqual({
      state: part,
      codeVerifier: part,
      nonce: part,
    });

    for (const value of [
      `${part}.${part}`,
      `${part}.${part}.${part}.${part}`,
      `${part}.${part}.xyz`,
      '',
    ])
      expect(readStateCookie(config, `__Host-oauth-state=${value}`)).toBeNull();

    expect(readStateCookie(config, null)).toBeNull();
    // Without the prefix, a sibling subdomain could have set it.
    expect(readStateCookie(config, `oauth-state=${part}.${part}.${part}`)).toBeNull();

    expect(
      readStateCookie({ secure: false }, `oauth-state=${part}.${part}.${part}`),
    ).not.toBeNull();
  });
});

describe('oauth options', () => {
  const provider = () =>
    oidc({ id: 'acme', issuer: ISSUER, clientId: CLIENT_ID, redirectUri: REDIRECT_URI });

  const options = (overrides: Partial<OAuthOptions> = {}): OAuthOptions => ({
    store: new MemoryProviderAccountStore(),
    providers: [provider()],
    ...overrides,
  });

  it('does nothing when the secureAccount hook runs on an instance no createAuth set up', async () => {
    const store = new MemoryProviderAccountStore();
    const plugin = oauth(options({ store }));

    await store.link({
      provider: 'acme',
      subject: 's',
      userId: 'u1',
      issuer: ISSUER,
      createdAt: 0,
      accessToken: null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    const hook = plugin.hooks?.secureAccount as (context: {
      userId: string;
      reason: 'password-reset';
    }) => Promise<void>;

    await hook({ userId: 'u1', reason: 'password-reset' });

    expect(await store.listByUser('u1')).toHaveLength(1);
  });

  it('refuses a missing store or providers, an empty or duplicate list, and a bad provider', () => {
    expect(() => oauth(options({ store: undefined as never }))).toThrow('oauth: store is required');

    expect(() => oauth(options({ providers: undefined as never }))).toThrow(
      'oauth: providers is required',
    );

    expect(() => oauth(options({ providers: 'acme' as never }))).toThrow('oauth: providers');

    expect(() => oauth(options({ providers: [] }))).toThrow(
      'oauth: providers must name at least one provider',
    );

    expect(() => oauth(options({ providers: [provider(), provider()] }))).toThrow(
      'oauth: duplicate provider id acme',
    );

    const custom = (id: unknown, redirectUri: unknown) =>
      ({ id, redirectUri, authorizationUrl: () => undefined, exchange: () => undefined }) as never;

    expect(() => oauth(options({ providers: [custom('Acme', REDIRECT_URI)] }))).toThrow(
      'oauth: a provider id is 1 to 32 lowercase letters, digits or hyphens',
    );

    expect(() =>
      oauth(options({ providers: [custom('acme', 'https://app.example/cb#x')] })),
    ).toThrow(
      'oauth acme: redirectUri must be an absolute https URL (http only on localhost) without a fragment',
    );
  });

  it('takes https redirect URIs, and plain http only on a loopback host', () => {
    const custom = (redirectUri: string) =>
      ({
        id: 'c',
        redirectUri,
        authorizationUrl: () => undefined,
        exchange: () => undefined,
      }) as never;

    for (const ok of [
      'https://app.example/cb',
      'http://localhost:3000/cb',
      'http://127.0.0.1/cb',
      'http://[::1]/cb',
    ])
      expect(() => oauth(options({ providers: [custom(ok)] })), ok).not.toThrow();

    for (const bad of [
      'http://app.example/cb',
      '/cb',
      'https://u:p@app.example/cb',
      'https://u@app.example/cb',
      'ftp://x/cb',
    ])
      expect(() => oauth(options({ providers: [custom(bad)] })), bad).toThrow('redirectUri');
  });

  it('checks autoLink, the return paths, the cipher, the HTTP settings and the windows', () => {
    expect(() => oauth(options({ autoLink: 'yes' as never }))).toThrow('oauth: autoLink');

    expect(() => oauth(options({ returnTo: { fallback: 'https://evil.example' } }))).toThrow(
      "oauth: returnTo.fallback must be app-relative paths, such as '/settings'",
    );

    expect(() => oauth(options({ returnTo: { allowed: ['//evil.example'] } }))).toThrow(
      'oauth: returnTo.allowed',
    );

    expect(() => oauth(options({ returnTo: { allowed: [7] as never } }))).toThrow(
      'oauth: returnTo.allowed',
    );

    expect(() => oauth(options({ tokens: { cipher: {} as never } }))).toThrow(
      'oauth: tokens.cipher must be a SecretCipher',
    );

    expect(() => oauth(options({ tokens: { cipher: null as never } }))).toThrow(
      'oauth: tokens.cipher',
    );

    expect(() => oauth(options({ tokens: { cipher: { encrypt: () => '' } as never } }))).toThrow(
      'oauth: tokens.cipher',
    );

    expect(() => oauth(options({ tokens: null as never }))).not.toThrow();
    expect(() => oauth(options({ tokens: false }))).not.toThrow();

    expect(() => oauth(options({ http: { timeout: '2m' } }))).toThrow(
      'oauth: http.timeout must be above zero and at most 60 seconds',
    );

    expect(() => oauth(options({ http: { timeout: 0 } }))).toThrow('oauth: http.timeout');

    expect(() => oauth(options({ http: { maxResponseBytes: -1 } }))).toThrow(
      'oauth: http.maxResponseBytes',
    );

    expect(() => oauth(options({ perIp: { limit: 0, window: '1m' } }))).toThrow(
      'oauth: perIp.limit',
    );

    expect(() => oauth(options({ perIp: { limit: undefined as never, window: '1m' } }))).toThrow(
      'oauth: perIp.limit',
    );

    expect(() => oauth(options({ perAccount: { limit: 1, window: undefined as never } }))).toThrow(
      'oauth: perAccount.window',
    );

    expect(() => oauth(options({ perAccount: { limit: 1, window: 'soon' as never } }))).toThrow(
      'oauth: perAccount.window',
    );
  });

  it('uses the global fetch by default', async () => {
    const original = globalThis.fetch;
    const seen: string[] = [];

    globalThis.fetch = (async (url: string) => {
      seen.push(url);

      return new Response('{}', { status: 500 });
    }) as typeof fetch;

    try {
      const plugin = oauth(options());

      const flows = (
        plugin.flows as (c: unknown) => { authorize: (i: unknown) => Promise<unknown> }
      )({
        throttle: { hit: async () => ({ allowed: true }), ipKey: (ip: string) => ip },
        tokens: {
          issueLink: async () => ({ token: 't' }),
          redeemLink: async () => ({ status: 'unknown' }),
        },
        random: () => undefined,
        logger: { warn: () => undefined },
        emit: async () => undefined,
        clock: { now: () => NOW },
      });

      await flows.authorize({ provider: 'acme', meta: { ip: '1.2.3.4' } });
    } finally {
      globalThis.fetch = original;
    }

    expect(seen).toEqual([`${ISSUER}/.well-known/openid-configuration`]);
  });
});
