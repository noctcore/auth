// A202: crossing issuers through a built-in provider's base URL.
//
// Subjects are only unique per issuer: GitHub numbers its users per
// instance, so user 42 on a GitHub Enterprise Server or a test stand-in is a
// different person from user 42 on github.com. If a provider pointed at
// another base kept the public issuer, an account made through one would
// sign in through the other, and a stand-in's (or an Enterprise Server's)
// user could take over the github.com account with the same id. The same
// holds for an ID token: a stand-in for Google must not be trusted with
// Google's other issuer spelling, and a callback's `iss` must name the base
// the provider is pointed at, not the public host.
//
// Stopped by: plugins/oauth/github.ts and plugins/oauth/discord.ts (the
//   issuer is the checked `baseUrl`, stored with each account and matched
//   against a callback's `iss`), plugins/oauth/google.ts (with another
//   `issuer`, the ID token's `iss` must equal it exactly and the
//   `accounts.google.com` alias is dropped), plugins/oauth/linking.ts (a
//   stored account whose issuer differs is refused with `issuer_changed`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import { discord, github, google } from '../../src/plugins/oauth';
import { baseUrlApp, credentials, oidcStandIn, signInAt } from '../oauth/base-url-setup';
import { fakeDiscord, fakeGitHub } from '../oauth/fixture-providers';
import { meta } from '../oauth/setup';

const GHE = { web: 'https://ghe.example', api: 'https://ghe.example/api/v3' };
const PUBLIC = { web: 'https://github.com', api: 'https://api.github.com' };

/** A GitHub at `bases` with user 42, and a provider pointed at it (or the public one). */
function gitHubAt(bases: typeof GHE) {
  const server = fakeGitHub(bases);

  server.user('42', {
    id: 42,
    emails: [{ email: 'octo@example.com', primary: true, verified: true }],
  });

  const provider =
    bases === PUBLIC
      ? github(credentials('github'))
      : github({ ...credentials('github'), baseUrl: bases.web, apiUrl: bases.api });

  return { server, provider };
}

describe('A202: an account at one GitHub never signs in at another', () => {
  it.each([
    ['an Enterprise Server account at github.com', GHE, PUBLIC],
    ['a github.com account at an Enterprise Server', PUBLIC, GHE],
    [
      'a stand-in account at github.com',
      { web: 'http://127.0.0.1:4010', api: 'http://127.0.0.1:4010/api/v3' },
      PUBLIC,
    ],
  ])('%s', async (_name, first, second) => {
    const before = gitHubAt(first);
    const appBefore = await baseUrlApp([before.provider], [before.server.handle]);

    const made = await signInAt(appBefore, 'github', (url) => before.server.approve(url, '42'));

    expect(made.ok).toBe(true);
    expect((await appBefore.store.find('github', '42'))?.issuer).toBe(first.web);

    // The same store, the provider now pointed at the other GitHub, its user 42 signing in.
    const after = gitHubAt(second);

    const appAfter = await baseUrlApp([after.provider], [after.server.handle], {
      store: appBefore.store,
    });

    expect(
      await signInAt(appAfter, 'github', (url) => after.server.approve(url, '42')),
    ).toMatchObject({ ok: false, reason: 'issuer_changed' });
  });

  it("a callback's iss must be the configured base, not github.com", async () => {
    const { server, provider } = gitHubAt(GHE);
    const app = await baseUrlApp([provider], [server.handle]);

    for (const iss of ['https://github.com', 'https://ghe.example/', 'http://ghe.example'])
      expect(
        await signInAt(
          app,
          'github',
          (url) => server.approve(url, '42'),
          (params) => params.set('iss', iss),
        ),
        iss,
      ).toMatchObject({ ok: false, reason: 'response_issuer' });
  });
});

describe('A202: a discord stand-in is its own issuer', () => {
  it("refuses Discord's own iss at a stand-in, and stores the stand-in's base", async () => {
    const base = 'http://localhost:4012';
    const server = fakeDiscord(base);

    const app = await baseUrlApp(
      [discord({ ...credentials('discord'), baseUrl: base })],
      [server.handle],
    );

    server.user('123456789', { id: '123456789', email: 'd@example.com', verified: true });

    expect(
      await signInAt(
        app,
        'discord',
        (url) => server.approve(url, '123456789'),
        (params) => params.set('iss', 'https://discord.com'),
      ),
    ).toMatchObject({ ok: false, reason: 'response_issuer' });

    expect(await signInAt(app, 'discord', (url) => server.approve(url, '123456789'))).toMatchObject(
      { ok: true },
    );

    expect((await app.store.find('discord', '123456789'))?.issuer).toBe(base);
  });
});

describe('A202: a google stand-in is trusted with its own issuer only', () => {
  it.each(['accounts.google.com', 'https://accounts.google.com', 'http://127.0.0.1:4013/'])(
    'refuses an ID token whose iss is %s',
    async (iss) => {
      const issuer = 'http://127.0.0.1:4013';
      const standIn = await oidcStandIn(issuer);

      const app = await baseUrlApp(
        [google({ ...credentials('google'), issuer })],
        [standIn.handle],
      );

      standIn.setNow(() => app.clock.now());
      standIn.idp.user('g-1', { email: 'g@example.com', emailVerified: true });
      standIn.idp.tweaks.claims = (claims) => ({ ...claims, iss });

      expect(await signInAt(app, 'google', (url) => standIn.idp.approve(url, 'g-1'))).toMatchObject(
        { ok: false, reason: 'id_token_issuer' },
      );
    },
  );

  it('refuses a discovery document that names another issuer than the configured base', async () => {
    const issuer = 'http://127.0.0.1:4013';
    const standIn = await oidcStandIn(issuer);
    const app = await baseUrlApp([google({ ...credentials('google'), issuer })], [standIn.handle]);

    standIn.idp.tweaks.discovery = (document) => ({
      ...document,
      issuer: 'https://accounts.google.com',
    });

    expect(await app.auth.oauth.authorize({ provider: 'google', meta: meta() })).toMatchObject({
      ok: false,
      reason: 'provider_unavailable',
    });
  });

  it('an account made at the stand-in never signs in at Google', async () => {
    const issuer = 'http://127.0.0.1:4013';
    const standIn = await oidcStandIn(issuer);

    const appBefore = await baseUrlApp(
      [google({ ...credentials('google'), issuer })],
      [standIn.handle],
    );

    standIn.setNow(() => appBefore.clock.now());
    standIn.idp.user('g-1', { email: 'g@example.com', emailVerified: true });

    expect(
      await signInAt(appBefore, 'google', (url) => standIn.idp.approve(url, 'g-1')),
    ).toMatchObject({ ok: true });

    const realGoogle = await oidcStandIn('https://accounts.google.com');

    const appAfter = await baseUrlApp([google(credentials('google'))], [realGoogle.handle], {
      store: appBefore.store,
    });

    realGoogle.setNow(() => appAfter.clock.now());
    realGoogle.idp.user('g-1', { email: 'g@example.com', emailVerified: true });

    expect(
      await signInAt(appAfter, 'google', (url) => realGoogle.idp.approve(url, 'g-1')),
    ).toMatchObject({ ok: false, reason: 'issuer_changed' });
  });
});
