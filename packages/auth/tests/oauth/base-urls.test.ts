// The base URL options of the built-in providers: `baseUrl` and `apiUrl` on
// github(), `baseUrl` on discord(), `issuer` on google(). How a base is read
// and normalised, that no option leaves every endpoint, issuer and API URL
// exactly as before, a GitHub Enterprise Server, and local stand-ins for
// end-to-end tests, in memory and over a real loopback socket. The refusals
// are attacks A201 (plain http) and A202 (issuer and base consistency).
import { once } from 'node:events';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';

import { discord, github, google } from '../../src/plugins/oauth';
import { checkBaseUrl, loopbackOriginsOf } from '../../src/plugins/oauth/base-url';
import { baseUrlApp, credentials, oidcStandIn, signInAt } from './base-url-setup';
import { fakeDiscord, fakeGitHub } from './fixture-providers';
import { providersApp } from './providers-setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

describe('checkBaseUrl: the base as the URL parser reads it', () => {
  it.each([
    ['https://ghe.example', 'https://ghe.example'],
    ['https://ghe.example/', 'https://ghe.example'],
    ['https://ghe.example/api/v3', 'https://ghe.example/api/v3'],
    ['https://ghe.example/api/v3//', 'https://ghe.example/api/v3'],
    ['HTTPS://GHE.Example:443/api/v3', 'https://ghe.example/api/v3'],
    ['https://ghe.example:8443', 'https://ghe.example:8443'],
    ['http://127.0.0.1:4010', 'http://127.0.0.1:4010'],
    ['http://127.9.8.7:4010/', 'http://127.9.8.7:4010'],
    ['http://127.1:4010', 'http://127.0.0.1:4010'],
    ['http://localhost:4010/stand-in/', 'http://localhost:4010/stand-in'],
    ['HTTP://LOCALHOST:4010', 'http://localhost:4010'],
    ['http://[::1]:4010', 'http://[::1]:4010'],
    ['http://[0:0:0:0:0:0:0:1]:4010', 'http://[::1]:4010'],
    // A backslash is a path separator in an http URL: the host is still 127.0.0.1.
    ['http://127.0.0.1:4010\\@evil.example', 'http://127.0.0.1:4010/@evil.example'],
  ])('%s is %s', (input, expected) => {
    expect(checkBaseUrl('test', input)).toBe(expected);
  });

  it('names the option in its refusal', () => {
    expect(() => checkBaseUrl('github acme: baseUrl', 'http://ghe.example')).toThrow(
      'github acme: baseUrl must be an https URL (plain http only on a loopback host: localhost, 127.0.0.0/8 or [::1]) without a user name, password, query, fragment, space or control character',
    );
  });
});

describe('the plain http origins each provider may use', () => {
  it('none without a base, none for https bases, the exact loopback origins otherwise', () => {
    const none = new Set<string>();

    expect(loopbackOriginsOf(github(credentials('github')))).toEqual(none);
    expect(loopbackOriginsOf(discord(credentials('discord')))).toEqual(none);
    expect(loopbackOriginsOf(google(credentials('google')))).toEqual(none);
    expect(loopbackOriginsOf({})).toEqual(none);

    expect(
      loopbackOriginsOf(
        github({
          ...credentials('github'),
          baseUrl: 'https://ghe.example',
          apiUrl: 'https://ghe.example/api/v3',
        }),
      ),
    ).toEqual(none);

    expect(
      loopbackOriginsOf(google({ ...credentials('google'), issuer: 'https://idp.example/google' })),
    ).toEqual(none);

    expect(
      loopbackOriginsOf(
        github({
          ...credentials('github'),
          baseUrl: 'http://127.0.0.1:4010/github',
          apiUrl: 'https://ghe.example/api/v3',
        }),
      ),
    ).toEqual(new Set(['http://127.0.0.1:4010']));

    expect(
      loopbackOriginsOf(
        github({
          ...credentials('github'),
          baseUrl: 'http://127.0.0.1:4010',
          apiUrl: 'http://localhost:4011/api',
        }),
      ),
    ).toEqual(new Set(['http://127.0.0.1:4010', 'http://localhost:4011']));

    expect(
      loopbackOriginsOf(discord({ ...credentials('discord'), baseUrl: 'http://[::1]:4012/d' })),
    ).toEqual(new Set(['http://[::1]:4012']));

    expect(
      loopbackOriginsOf(google({ ...credentials('google'), issuer: 'http://localhost:4013/g' })),
    ).toEqual(new Set(['http://localhost:4013']));
  });
});

describe('no option: every endpoint, issuer and API URL as before', () => {
  it('github, discord and google ask the same URLs and store the same issuers', async () => {
    const app = await providersApp();

    for (const [provider, issuer] of [
      ['github', 'https://github.com'],
      ['discord', 'https://discord.com'],
      ['google', 'https://accounts.google.com'],
    ] as const) {
      app.person(provider, '4242', `${provider}@example.com`, true);

      const request = await app.start({ provider });
      const url = new URL(request.url);

      expect(`${url.origin}${url.pathname}`).toBe(
        {
          github: 'https://github.com/login/oauth/authorize',
          discord: 'https://discord.com/oauth2/authorize',
          google: 'https://accounts.google.com/authorize',
        }[provider],
      );

      const done = await app.finish(
        app.approve(provider, request.url, '4242'),
        app.cookieHeader(request),
        { provider },
      );

      expect(done.ok).toBe(true);
      expect((await app.store.find(provider, '4242'))?.issuer).toBe(issuer);
    }

    expect(app.githubApi.requests.map((request) => request.url)).toEqual([
      'https://github.com/login/oauth/access_token',
      'https://api.github.com/user',
      'https://api.github.com/user/emails',
    ]);

    expect(app.discordApi.requests.map((request) => request.url)).toEqual([
      'https://discord.com/api/oauth2/token',
      'https://discord.com/api/v10/users/@me',
    ]);

    expect(app.googleIdp.requests.map((request) => request.url)).toEqual([
      'https://accounts.google.com/.well-known/openid-configuration',
      'https://accounts.google.com/token',
      'https://accounts.google.com/jwks',
    ]);
  });

  it('the provider objects carry the same issuers', () => {
    expect(github(credentials('github')).issuer).toBe('https://github.com');
    expect(discord(credentials('discord')).issuer).toBe('https://discord.com');
    expect(google(credentials('google')).issuer).toBe('https://accounts.google.com');
  });

  it("google: an issuer option that spells Google's own issuer keeps both of Google's spellings", async () => {
    const standIn = await oidcStandIn('https://accounts.google.com');
    const provider = google({ ...credentials('google'), issuer: 'https://accounts.google.com/' });
    const app = await baseUrlApp([provider], [standIn.handle]);

    standIn.setNow(() => app.clock.now());
    standIn.idp.user('g-1', { email: 'g@example.com', emailVerified: true });
    standIn.idp.tweaks.claims = (claims) => ({ ...claims, iss: 'accounts.google.com' });

    expect(provider.issuer).toBe('https://accounts.google.com');

    expect(await signInAt(app, 'google', (url) => standIn.idp.approve(url, 'g-1'))).toMatchObject({
      ok: true,
    });
  });
});

describe('github: a GitHub Enterprise Server', () => {
  const ghe = { web: 'https://ghe.example', api: 'https://ghe.example/api/v3' };

  it('sends the person to the server, reads the API at /api/v3 and stores the server as the issuer', async () => {
    const server = fakeGitHub(ghe);

    const provider = github({
      ...credentials('github'),
      baseUrl: 'https://ghe.example/',
      apiUrl: 'https://ghe.example/api/v3/',
    });

    const app = await baseUrlApp([provider], [server.handle]);

    server.user('7', {
      id: 7,
      emails: [{ email: 'mona@ghe.example', primary: true, verified: true }],
    });

    const request = await app.start({ provider: 'github' });
    const url = new URL(request.url);

    expect(`${url.origin}${url.pathname}`).toBe('https://ghe.example/login/oauth/authorize');

    const done = await app.finish(server.approve(request.url, '7'), app.cookieHeader(request), {
      provider: 'github',
    });

    expect(done.ok).toBe(true);
    expect(provider.issuer).toBe('https://ghe.example');
    expect((await app.store.find('github', '7'))?.issuer).toBe('https://ghe.example');

    expect(app.requested).toEqual([
      'https://ghe.example/login/oauth/access_token',
      'https://ghe.example/api/v3/user',
      'https://ghe.example/api/v3/user/emails',
    ]);
  });

  it("accepts a callback whose iss is the server's base", async () => {
    const server = fakeGitHub(ghe);
    const provider = github({ ...credentials('github'), baseUrl: ghe.web, apiUrl: ghe.api });
    const app = await baseUrlApp([provider], [server.handle]);

    server.user('7', {
      id: 7,
      emails: [{ email: 'mona@ghe.example', primary: true, verified: true }],
    });

    const done = await signInAt(
      app,
      'github',
      (url) => server.approve(url, '7'),
      (params) => params.set('iss', 'https://ghe.example'),
    );

    expect(done.ok).toBe(true);
  });
});

describe('local stand-ins over plain http on a loopback host', () => {
  it('github: the web base and the API on two loopback origins', async () => {
    const bases = { web: 'http://127.0.0.1:4010', api: 'http://localhost:4011' };
    const server = fakeGitHub(bases);
    const provider = github({ ...credentials('github'), baseUrl: bases.web, apiUrl: bases.api });
    const app = await baseUrlApp([provider], [server.handle]);

    server.user('9', {
      id: 9,
      emails: [{ email: 'stand-in@example.com', primary: true, verified: true }],
    });

    const done = await signInAt(app, 'github', (url) => server.approve(url, '9'));

    if (!done.ok || done.value.kind !== 'session') throw new Error(JSON.stringify(done));

    expect((await app.store.find('github', '9'))?.issuer).toBe('http://127.0.0.1:4010');

    expect(app.requested).toEqual([
      'http://127.0.0.1:4010/login/oauth/access_token',
      'http://localhost:4011/user',
      'http://localhost:4011/user/emails',
    ]);
  });

  it('discord: every endpoint and the iss it sends follow the base', async () => {
    const base = 'http://[::1]:4012/discord';
    const server = fakeDiscord(base);
    const provider = discord({ ...credentials('discord'), baseUrl: `${base}/` });
    const app = await baseUrlApp([provider], [server.handle]);

    server.user('123456789', { id: '123456789', email: 'd@example.com', verified: true });

    const done = await signInAt(app, 'discord', (url) => server.approve(url, '123456789'));

    expect(done.ok).toBe(true);
    expect((await app.store.find('discord', '123456789'))?.issuer).toBe(base);

    expect(app.requested).toEqual([
      'http://[::1]:4012/discord/api/oauth2/token',
      'http://[::1]:4012/discord/api/v10/users/@me',
    ]);
  });

  it('google: discovery, the key set and the token endpoint at the stand-in issuer', async () => {
    const issuer = 'http://127.0.0.1:4013';
    const standIn = await oidcStandIn(issuer);
    const provider = google({ ...credentials('google'), issuer });
    const app = await baseUrlApp([provider], [standIn.handle]);

    standIn.setNow(() => app.clock.now());
    standIn.idp.user('g-1', { email: 'g@example.com', emailVerified: true });

    const done = await signInAt(app, 'google', (url) => standIn.idp.approve(url, 'g-1'));

    expect(done.ok).toBe(true);
    expect(provider.issuer).toBe(issuer);
    expect((await app.store.find('google', 'g-1'))?.issuer).toBe(issuer);

    expect(app.requested).toEqual([
      `${issuer}/.well-known/openid-configuration`,
      `${issuer}/token`,
      `${issuer}/jwks`,
    ]);
  });

  /** A GitHub stand-in served by a real HTTP server on 127.0.0.1. */
  async function listeningGitHub() {
    let origin = '';
    let server: ReturnType<typeof fakeGitHub> | null = null;

    const http = createServer((incoming: IncomingMessage, outgoing: ServerResponse) => {
      const chunks: Buffer[] = [];

      incoming.on('data', (chunk: Buffer) => chunks.push(chunk));

      incoming.on('end', () => {
        const body = Buffer.concat(chunks);

        const request = new Request(`${origin}${incoming.url ?? '/'}`, {
          method: incoming.method ?? 'GET',
          headers: incoming.headers as Record<string, string>,
          ...(body.length > 0 ? { body } : {}),
        });

        void (server as ReturnType<typeof fakeGitHub>).handle(request).then(async (answer) => {
          const response = answer ?? new Response('{}', { status: 404 });

          outgoing.writeHead(response.status, { 'content-type': 'application/json' });
          outgoing.end(await response.text());
        });
      });
    });

    http.listen(0, '127.0.0.1');
    await once(http, 'listening');

    origin = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
    server = fakeGitHub({ web: origin, api: `${origin}/api/v3` });

    return { origin, server, close: () => http.close() };
  }

  it.skipIf(!hasLocalFilesAndSockets)(
    'github: a whole sign-in against a stand-in on a real loopback socket, with the global fetch',
    async () => {
      const standIn = await listeningGitHub();

      try {
        const provider = github({
          ...credentials('github'),
          baseUrl: standIn.origin,
          apiUrl: `${standIn.origin}/api/v3`,
        });

        // No `http.fetch`: the plugin's client calls the stand-in with the global fetch.
        const app = await baseUrlApp([provider], [], { http: {} });

        standIn.server.user('31', {
          id: 31,
          emails: [{ email: 'socket@example.com', primary: true, verified: true }],
        });

        const done = await signInAt(app, 'github', (url) => standIn.server.approve(url, '31'));

        expect(done.ok).toBe(true);
        expect((await app.store.find('github', '31'))?.issuer).toBe(standIn.origin);
        expect(app.requested).toEqual([]);

        expect(standIn.server.requests.map((request) => request.url)).toEqual([
          `${standIn.origin}/login/oauth/access_token`,
          `${standIn.origin}/api/v3/user`,
          `${standIn.origin}/api/v3/user/emails`,
        ]);
      } finally {
        standIn.close();
      }
    },
  );
});
