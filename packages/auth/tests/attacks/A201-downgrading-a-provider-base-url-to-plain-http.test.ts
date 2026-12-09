// A201: downgrading a built-in provider's base URL to plain http.
//
// The base URL options (`baseUrl` and `apiUrl` on github(), `baseUrl` on
// discord(), `issuer` on google()) exist for a GitHub Enterprise Server and
// for local stand-ins in end-to-end tests. A production config that points
// one at a plain http host, by mistake or through an environment variable an
// attacker can set, would send the client secret, the authorization code,
// the PKCE verifier and the access token in the clear to anyone on the path.
// A URL that only looks like a loopback address (`http://127.0.0.1@evil`,
// `localhost.evil`, `127.0.0.1.nip.io`) would do the same while passing a
// string check. And the loopback allowance itself must not leak: a discovery
// document or another provider must not use it to reach a plain http address.
//
// Stopped by: plugins/oauth/base-url.ts (`checkBaseUrl` refuses, when the
//   provider is created, a base that is not https unless it is http on a
//   loopback host, `localhost`, `127.0.0.0/8` or `[::1]`, decided on the URL
//   as the parser reads it; no user name, password, query or fragment;
//   `allowLoopbackBases` records the exact loopback origins of one provider),
//   plugins/oauth/http.ts (plain http only to those origins of the provider
//   in hand), plugins/oauth/runtime.ts (`providerContext` hands each provider
//   a client with its own origins only), plugins/oauth/provider.ts (the
//   authorization URL check), plugins/oauth/oidc.ts (discovery endpoints
//   plain http only on the origin of a loopback issuer google() was given).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import {
  codeChallenge,
  discord,
  github,
  google,
  OAuthError,
  oidc,
  type OAuthProvider,
} from '../../src/plugins/oauth';
import { checkBaseUrl } from '../../src/plugins/oauth/base-url';
import { createHttp } from '../../src/plugins/oauth/http';
import { baseUrlApp, credentials, oidcStandIn } from '../oauth/base-url-setup';
import { fakeGitHub } from '../oauth/fixture-providers';
import { meta } from '../oauth/setup';

/** Bases that are not https and not plain http on a loopback host, or carry what a base must not. */
const REFUSED = [
  'http://ghe.example',
  'http://GHE.example/api/v3',
  'http://10.0.0.1',
  'http://0.0.0.0:4010',
  'http://169.254.169.254',
  // Look like loopback to a string check; the parsed host is another.
  'http://127.0.0.1@evil.example',
  'http://localhost@evil.example',
  'http://localhost.evil.example',
  'http://a.localhost',
  'http://localhost.',
  'http://127.0.0.1.nip.io',
  'http://127.0.0.1%2eevil.example',
  'http://[::ffff:127.0.0.1]:4010',
  'http://[::2]',
  // Credentials, a query or a fragment, even empty.
  'https://user:secret@ghe.example',
  'https://user@ghe.example',
  'https://:secret@ghe.example',
  'http://user@127.0.0.1:4010',
  'https://ghe.example?tenant=a',
  'https://ghe.example/?',
  'https://ghe.example#x',
  'https://ghe.example/#',
  'http://evil.example#@127.0.0.1',
  'http://evil.example?@127.0.0.1',
  // Other schemes, in any case.
  'ftp://ghe.example',
  'ws://127.0.0.1:4010',
  'wss://ghe.example',
  'file:///etc/passwd',
  'javascript:alert(1)',
  'data:text/plain,x',
  'HTTPX://ghe.example',
  // Not absolute, or spelled with what the parser trims or drops.
  '//ghe.example',
  'ghe.example',
  '/api/v3',
  '',
  ' https://ghe.example',
  'https://ghe.example\n',
  'https://gh\te.example',
  // A DEL the parser would percent-encode in the path.
  'https://ghe.example/a\u007fb',
];

describe('A201: a plain http base is refused when the provider is created', () => {
  it.each(REFUSED)('%s', (base) => {
    expect(() => checkBaseUrl('test', base)).toThrow('must be an https URL');

    expect(() =>
      github({ ...credentials('github'), baseUrl: base, apiUrl: 'https://ghe.example/api/v3' }),
    ).toThrow('github github: baseUrl must be an https URL');

    expect(() =>
      github({ ...credentials('github'), baseUrl: 'https://ghe.example', apiUrl: base }),
    ).toThrow('github github: apiUrl must be an https URL');

    expect(() => discord({ ...credentials('discord'), baseUrl: base })).toThrow(
      'discord discord: baseUrl must be an https URL',
    );

    expect(() => google({ ...credentials('google'), issuer: base })).toThrow(
      'google google: issuer must be an https URL',
    );
  });

  it('refuses a base that is not a string', () => {
    for (const base of [42, null, {}, ['https://ghe.example'], new URL('https://ghe.example')])
      expect(() => checkBaseUrl('test', base)).toThrow('must be an https URL');
  });

  it('accepts https anywhere and plain http on every loopback spelling the parser normalises', () => {
    for (const base of [
      'https://ghe.example',
      'HTTPS://ghe.example',
      'http://127.0.0.1:4010',
      'http://127.255.255.254',
      'http://0x7f.1',
      'http://localhost',
      'http://LocalHost:4010',
      'http://[::1]',
    ])
      expect(() => discord({ ...credentials('discord'), baseUrl: base }), base).not.toThrow();
  });

  it('github: a half-set pair is refused (baseUrl without apiUrl, or apiUrl without baseUrl); the two are not cross-checked', () => {
    expect(() => github({ ...credentials('github'), baseUrl: 'https://ghe.example' })).toThrow(
      'github github: baseUrl and apiUrl must be set together',
    );

    expect(() =>
      github({ ...credentials('github'), id: 'ghe', apiUrl: 'https://ghe.example/api/v3' }),
    ).toThrow('github ghe: baseUrl and apiUrl must be set together');
  });
});

describe('A201: the loopback allowance stays with the provider it was configured on', () => {
  const STAND_IN = 'http://127.0.0.1:4010';

  it('the client refuses plain http to another loopback origin, with credentials, or with no allowance', async () => {
    const seen: string[] = [];

    const http = createHttp({
      fetch: (input) => {
        seen.push(input instanceof Request ? input.url : input.toString());

        return Promise.resolve(Response.json({}));
      },
      timeoutMs: 1000,
      maxResponseBytes: 1024,
      loopbackOrigins: new Set([STAND_IN]),
    });

    const plain = createHttp({
      fetch: () => Promise.resolve(Response.json({})),
      timeoutMs: 1000,
      maxResponseBytes: 1024,
    });

    await expect(http.getJson(`${STAND_IN}/user`)).resolves.toEqual({});

    for (const url of [
      'http://127.0.0.1:4011/user',
      'http://localhost:4010/user',
      'http://user@127.0.0.1:4010/user',
      'http://user:secret@127.0.0.1:4010/user',
      'http://:secret@127.0.0.1:4010/user',
      'http://evil.example/user',
      'ws://127.0.0.1:4010/user',
    ])
      await expect(http.getJson(url), url).rejects.toMatchObject({ reason: 'not_https' });

    await expect(plain.getJson(`${STAND_IN}/user`)).rejects.toMatchObject({ reason: 'not_https' });

    // Only plain http is let through by origin: an origin of another scheme in the set changes nothing.
    const other = createHttp({
      fetch: () => Promise.resolve(Response.json({})),
      timeoutMs: 1000,
      maxResponseBytes: 1024,
      loopbackOrigins: new Set(['ws://127.0.0.1:4010']),
    });

    await expect(other.getJson('ws://127.0.0.1:4010/user')).rejects.toMatchObject({
      reason: 'not_https',
    });

    expect(seen).toEqual([`${STAND_IN}/user`]);
  });

  /** A custom provider next to a stand-in, sending the browser and the server to the stand-in's origin. */
  function borrower(): OAuthProvider & { readonly asked: string[] } {
    const asked: string[] = [];

    return {
      id: 'borrower',
      redirectUri: 'https://app.example/auth/callback/borrower',
      asked,
      authorizationUrl(input) {
        const url = new URL(`${STAND_IN}/authorize`);

        url.searchParams.set('state', input.state);
        url.searchParams.set('redirect_uri', 'https://app.example/auth/callback/borrower');
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('code_challenge_method', 'S256');
        url.searchParams.set('code_challenge', codeChallenge(input.codeVerifier));

        return Promise.resolve(url);
      },
      async exchange(_input, context) {
        try {
          await context.http.getJson(`${STAND_IN}/user`);
        } catch (error) {
          asked.push((error as OAuthError).reason);
        }

        throw new OAuthError('borrowed');
      },
    };
  }

  it("another provider's authorization URL on the stand-in's origin is refused", async () => {
    const server = fakeGitHub({ web: STAND_IN, api: `${STAND_IN}/api/v3` });

    const standIn = github({
      ...credentials('github'),
      baseUrl: STAND_IN,
      apiUrl: `${STAND_IN}/api/v3`,
    });

    const app = await baseUrlApp([standIn, borrower()], [server.handle]);

    expect(await app.auth.oauth.authorize({ provider: 'borrower', meta: meta() })).toMatchObject({
      ok: false,
      reason: 'authorization_url_not_https',
    });

    // The stand-in itself may send the browser there.
    expect(await app.auth.oauth.authorize({ provider: 'github', meta: meta() })).toMatchObject({
      ok: true,
    });
  });

  it("another provider's request to the stand-in's origin is refused by the plugin's client", async () => {
    const server = fakeGitHub({ web: STAND_IN, api: `${STAND_IN}/api/v3` });

    const standIn = github({
      ...credentials('github'),
      baseUrl: STAND_IN,
      apiUrl: `${STAND_IN}/api/v3`,
    });

    const custom = borrower();

    // The borrower's authorization URL passes once it is https; its exchange still asks the stand-in.
    const https: OAuthProvider = {
      ...custom,
      authorizationUrl: async (input, context) => {
        const url = await custom.authorizationUrl(input, context);

        return new URL(`https://borrower.example/authorize${url.search}`);
      },
    };

    const app = await baseUrlApp([standIn, https], [server.handle]);
    const request = await app.start({ provider: 'borrower' });

    const done = await app.finish(
      new URLSearchParams({ code: 'c', state: request.state }),
      app.cookieHeader(request),
      { provider: 'borrower' },
    );

    expect(done).toMatchObject({ ok: false, reason: 'borrowed' });
    expect(custom.asked).toEqual(['not_https']);
    expect(app.requested).toEqual([]);
  });

  it("a generic OIDC provider's discovery document cannot list a plain http endpoint on the stand-in's origin", async () => {
    const server = fakeGitHub({ web: STAND_IN, api: `${STAND_IN}/api/v3` });

    const standIn = github({
      ...credentials('github'),
      baseUrl: STAND_IN,
      apiUrl: `${STAND_IN}/api/v3`,
    });

    const app = await baseUrlApp([standIn], [server.handle]);

    app.idp.tweaks.discovery = (document) => ({
      ...document,
      token_endpoint: `${STAND_IN}/login/oauth/access_token`,
    });

    expect(await app.auth.oauth.authorize({ provider: 'acme', meta: meta() })).toMatchObject({
      ok: false,
      reason: 'provider_unavailable',
    });

    expect(app.requested).toEqual(['https://idp.example/.well-known/openid-configuration']);
  });

  it("google at a loopback issuer: discovery endpoints only on the issuer's own origin", async () => {
    const issuer = 'http://127.0.0.1:4013';

    for (const [name, value] of [
      ['authorization_endpoint', 'http://127.0.0.1:4014/authorize'],
      ['token_endpoint', 'http://localhost:4013/token'],
      ['jwks_uri', 'http://evil.example/jwks'],
      ['token_endpoint', 'http://user@127.0.0.1:4013/token'],
    ] as const) {
      const standIn = await oidcStandIn(issuer);
      const provider = google({ ...credentials('google'), issuer });

      standIn.idp.tweaks.discovery = (document) => ({ ...document, [name]: value });

      const app = await baseUrlApp([provider], [standIn.handle]);

      expect(
        await app.auth.oauth.authorize({ provider: 'google', meta: meta() }),
        `${name} ${value}`,
      ).toMatchObject({ ok: false, reason: 'provider_unavailable' });

      expect(app.requested).toEqual([`${issuer}/.well-known/openid-configuration`]);
    }
  });

  it('the generic oidc() provider still takes no plain http issuer at all', () => {
    for (const issuer of ['http://127.0.0.1:4013', 'http://localhost', 'http://[::1]'])
      expect(() =>
        oidc({
          id: 'acme',
          issuer,
          clientId: 'c',
          redirectUri: 'https://app.example/auth/callback/acme',
        }),
      ).toThrow('issuer must be an https URL');
  });
});
