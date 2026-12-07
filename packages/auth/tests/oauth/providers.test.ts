// The named providers (google, github, discord) against the in-memory fakes:
// the authorization request each builds, a whole sign-up through each, how
// each reads the identity and the address, and the configuration each refuses.
import { describe, expect, it } from 'vitest';

import { codeChallenge, discord, github, google } from '../../src/plugins/oauth';
import { PROVIDER_CLIENT_ID, PROVIDER_CLIENT_SECRET, redirectUriFor } from './fixture-providers';
import { NAMED, providersApp, type Named } from './providers-setup';

const ENDPOINTS: Record<Named, string> = {
  google: 'https://accounts.google.com/authorize',
  github: 'https://github.com/login/oauth/authorize',
  discord: 'https://discord.com/oauth2/authorize',
};

const SCOPES: Record<Named, string> = {
  google: 'openid email',
  github: 'read:user user:email',
  discord: 'identify email',
};

const ISSUERS: Record<Named, string> = {
  google: 'https://accounts.google.com',
  github: 'https://github.com',
  discord: 'https://discord.com',
};

const credentials = (provider: Named) => ({
  clientId: PROVIDER_CLIENT_ID,
  clientSecret: PROVIDER_CLIENT_SECRET,
  redirectUri: redirectUriFor(provider),
});

describe('named providers: the authorization request', () => {
  it.each(NAMED)(
    '%s: the endpoint, the S256 challenge, the state, the redirect_uri and the scopes',
    async (provider) => {
      const app = await providersApp();
      const request = await app.start({ provider });
      const url = new URL(request.url);

      expect(`${url.origin}${url.pathname}`).toBe(ENDPOINTS[provider]);
      expect(url.searchParams.get('response_type')).toBe('code');
      expect(url.searchParams.get('client_id')).toBe(PROVIDER_CLIENT_ID);
      expect(url.searchParams.get('state')).toBe(request.state);
      expect(url.searchParams.get('redirect_uri')).toBe(redirectUriFor(provider));
      expect(url.searchParams.get('code_challenge_method')).toBe('S256');
      expect(url.searchParams.get('code_challenge')).toBe(codeChallenge(request.codeVerifier));
      expect(url.searchParams.get('scope')).toBe(SCOPES[provider]);
    },
  );
});

describe('named providers: a whole sign-up', () => {
  it.each(NAMED)(
    '%s: a vouched address makes a verified account linked by the provider id',
    async (provider) => {
      const app = await providersApp();

      app.person(provider, '4242', `${provider}@example.com`, true);

      const done = await app.signInWith(provider, '4242');

      if (!done.ok || done.value.kind !== 'session') throw new Error(JSON.stringify(done));

      const userId = done.value.session.session.userId;

      expect(done.value.created).toBe(true);

      expect(await app.stores.users.findById(userId)).toMatchObject({
        email: `${provider}@example.com`,
        emailVerified: true,
      });

      expect(await app.store.find(provider, '4242')).toMatchObject({
        userId,
        issuer: ISSUERS[provider],
      });

      // The next sign-in finds the same account by the subject.
      const again = await app.signInWith(provider, '4242');

      expect(again.ok && again.value.kind === 'session' && again.value.session.session.userId).toBe(
        userId,
      );
    },
  );

  it.each(NAMED)(
    '%s: a stolen code without the verifier is refused at the token endpoint',
    async (provider) => {
      const app = await providersApp();

      app.person(provider, '4242', `${provider}@example.com`, true);

      const first = await app.start({ provider });
      const second = await app.start({ provider });
      // The code was issued for the first flow; the attacker replays it in their own.
      const params = app.approve(provider, first.url, '4242');

      params.set('state', second.state);

      expect(await app.finish(params, app.cookieHeader(second), { provider })).toMatchObject({
        ok: false,
        code: 'oauth_failed',
      });

      expect(await app.store.find(provider, '4242')).toBeNull();
    },
  );
});

describe('github', () => {
  it('reads the id and the emails API with the access token, and never the profile address', async () => {
    const app = await providersApp();

    app.githubApi.user('77', {
      id: 77,
      email: 'someone-else@example.com',
      emails: [
        { email: 'other@example.com', primary: false, verified: true },
        { email: 'octo@example.com', primary: true, verified: true },
      ],
    });

    const done = await app.signInWith('github', '77');

    if (!done.ok || done.value.kind !== 'session') throw new Error(JSON.stringify(done));

    expect((await app.stores.users.findById(done.value.session.session.userId))?.email).toBe(
      'octo@example.com',
    );

    const api = app.githubApi.requests.filter((r) => r.url.startsWith('https://api.github.com/'));

    expect(api.map((r) => r.url)).toEqual([
      'https://api.github.com/user',
      'https://api.github.com/user/emails',
    ]);

    for (const r of api) {
      expect(r.headers.get('authorization')).toMatch(/^Bearer access-\d+$/u);
      expect(r.headers.get('user-agent')).toBe('noctcore-auth');
      expect(r.headers.get('accept')).toBe('application/vnd.github+json');
    }
  });

  it('counts the address as unvouched with an unverified primary, only a verified non-primary, two primaries, or none', async () => {
    const app = await providersApp();

    const cases = [
      [{ email: 'a@example.com', primary: true, verified: false }],
      [{ email: 'a@example.com', primary: false, verified: true }],
      [
        { email: 'a@example.com', primary: true, verified: true },
        { email: 'b@example.com', primary: true, verified: true },
      ],
      [],
    ];

    for (const [index, emails] of cases.entries()) {
      const subject = String(100 + index);

      app.githubApi.user(subject, { id: Number(subject), email: 'a@example.com', emails });

      const done = await app.signInWith('github', subject);

      expect(done, JSON.stringify(emails)).toMatchObject({ ok: false, code: 'oauth_failed' });
      expect(done.ok ? '' : done.reason).toMatch(/^provider_email_(unverified|missing)$/u);
    }
  });

  it('skips entries of the emails list that are not objects', async () => {
    const app = await providersApp();

    app.githubApi.user('79', {
      id: 79,
      emailsRaw: [
        null,
        ['octo@example.com'],
        'octo@example.com',
        7,
        { email: 'octo@example.com', primary: true, verified: true },
      ],
    });

    const done = await app.signInWith('github', '79');

    if (!done.ok || done.value.kind !== 'session') throw new Error(JSON.stringify(done));

    expect((await app.stores.users.findById(done.value.session.session.userId))?.email).toBe(
      'octo@example.com',
    );
  });

  it('refuses an id that is not a positive integer', async () => {
    const app = await providersApp();

    for (const [index, id] of ['77', 0, -1, 1.5, null, 2 ** 53].entries()) {
      const subject = String(200 + index);

      app.githubApi.user(subject, {
        id,
        emails: [{ email: 'a@example.com', primary: true, verified: true }],
      });

      expect(await app.signInWith('github', subject), String(id)).toMatchObject({
        ok: false,
        reason: 'github_user_id',
      });
    }
  });

  it.each([403, 500])(
    'refuses a sign-in when /user answers and /user/emails answers %i, also for a linked account',
    async (status) => {
      const app = await providersApp();
      const emails = [{ email: 'octo@example.com', primary: true, verified: true }];

      app.githubApi.user('77', { id: 77, emails });

      const first = await app.signInWith('github', '77');

      expect(first.ok && first.value.kind).toBe('session');

      // A new person and the linked one: neither goes on without the address check.
      app.githubApi.user('78', { id: 78, emails, emailsStatus: status });
      app.githubApi.user('77', { id: 77, emails, emailsStatus: status });

      for (const subject of ['78', '77'])
        expect(await app.signInWith('github', subject), subject).toMatchObject({
          ok: false,
          code: 'oauth_failed',
          reason: `status_${status}`,
        });

      expect(await app.store.find('github', '78')).toBeNull();

      expect(
        app.githubApi.requests.filter((r) => r.url === 'https://api.github.com/user').length,
      ).toBe(3);
    },
  );

  it('refuses a sign-in when the emails API refuses, and a token answer that is an error with a 200', async () => {
    const app = await providersApp();
    const request = await app.start({ provider: 'github' });

    // No such person behind the token: the API answers 401.
    expect(
      await app.finish(app.approve('github', request.url, '999'), app.cookieHeader(request), {
        provider: 'github',
      }),
    ).toMatchObject({ ok: false, reason: 'status_401' });

    const replayed = await app.start({ provider: 'github' });
    const params = new URLSearchParams({ code: 'never-issued', state: replayed.state });

    expect(
      await app.finish(params, app.cookieHeader(replayed), { provider: 'github' }),
    ).toMatchObject({ ok: false, reason: 'token_response' });
  });

  it('refuses a callback whose iss names another issuer', async () => {
    const app = await providersApp();

    app.person('github', '77', 'octo@example.com', true);

    const request = await app.start({ provider: 'github' });
    const params = app.approve('github', request.url, '77');

    params.set('iss', 'https://evil.example');

    expect(
      await app.finish(params, app.cookieHeader(request), { provider: 'github' }),
    ).toMatchObject({ ok: false, reason: 'response_issuer' });
  });
});

describe('discord', () => {
  it('vouches for the address only when verified is the boolean true', async () => {
    const app = await providersApp();

    for (const [index, verified] of [false, undefined, 'true', 1].entries()) {
      const subject = String(300 + index);

      app.discordApi.user(subject, { id: subject, email: 'wumpus@example.com', verified });

      expect(await app.signInWith('discord', subject), String(verified)).toMatchObject({
        ok: false,
        reason: 'provider_email_unverified',
      });
    }

    app.discordApi.user('310', { id: '310', email: null, verified: true });

    expect(await app.signInWith('discord', '310')).toMatchObject({
      ok: false,
      reason: 'provider_email_missing',
    });
  });

  it('refuses a callback without iss or with another one (Discord sends it on every response)', async () => {
    const app = await providersApp();

    app.person('discord', '400', 'wumpus@example.com', true);

    for (const iss of [null, 'https://evil.example', 'https://discord.com/']) {
      const request = await app.start({ provider: 'discord' });
      const params = app.approve('discord', request.url, '400');

      if (iss === null) params.delete('iss');
      else params.set('iss', iss);

      expect(
        await app.finish(params, app.cookieHeader(request), { provider: 'discord' }),
        String(iss),
      ).toMatchObject({ ok: false, reason: 'response_issuer' });
    }
  });

  it('refuses an id that is not a snowflake', async () => {
    const app = await providersApp();

    for (const [index, id] of [400, '', 'abc', '0123', '1'.repeat(21)].entries()) {
      const subject = String(500 + index);

      app.discordApi.user(subject, { id, email: 'w@example.com', verified: true });

      expect(await app.signInWith('discord', subject), String(id)).toMatchObject({
        ok: false,
        reason: 'discord_user_id',
      });
    }
  });
});

describe('google', () => {
  it('accepts both issuer spellings Google documents, each exactly, and stores the https one', async () => {
    const app = await providersApp();

    app.person('google', 'g-1', 'g@example.com', true);
    app.googleIdp.tweaks.claims = (claims) => ({ ...claims, iss: 'accounts.google.com' });

    const done = await app.signInWith('google', 'g-1');

    expect(done.ok).toBe(true);
    expect((await app.store.find('google', 'g-1'))?.issuer).toBe('https://accounts.google.com');

    for (const iss of [
      'https://accounts.google.com/',
      'http://accounts.google.com',
      'evil.example',
    ]) {
      app.googleIdp.tweaks.claims = (claims) => ({ ...claims, iss });

      expect(await app.signInWith('google', 'g-1'), iss).toMatchObject({
        ok: false,
        reason: 'id_token_issuer',
      });
    }
  });

  it('refuses an ID token issued to another client', async () => {
    const app = await providersApp();

    app.person('google', 'g-2', 'g@example.com', true);
    app.googleIdp.tweaks.claims = (claims) => ({ ...claims, aud: 'another-client' });

    expect(await app.signInWith('google', 'g-2')).toMatchObject({
      ok: false,
      reason: 'id_token_audience',
    });
  });
});

describe('named providers: configuration', () => {
  it('refuses a missing client secret, a bad id or redirect_uri, and scopes the identity cannot be read with', () => {
    for (const make of [google, github, discord]) {
      expect(() => make({ ...credentials('github'), clientSecret: '' })).toThrow('clientSecret');
      expect(() => make({ ...credentials('github'), clientId: '' })).toThrow('clientId');
      expect(() => make({ ...credentials('github'), id: 'Bad Id' })).toThrow('provider id');

      expect(() =>
        make({ ...credentials('github'), redirectUri: 'http://app.example/cb' }),
      ).toThrow('redirectUri');
    }

    expect(() => github({ ...credentials('github'), scopes: ['read:user'] })).toThrow('user:email');
    expect(() => discord({ ...credentials('discord'), scopes: ['email'] })).toThrow('identify');
    expect(() => google({ ...credentials('google'), scopes: ['email'] })).toThrow('openid');
    expect(() => google({ ...credentials('google'), cacheTtl: '2d' })).toThrow('cacheTtl');
    expect(google({ ...credentials('google'), cacheTtl: '2h' }).id).toBe('google');

    expect(github({ ...credentials('github'), scopes: ['user'] }).id).toBe('github');
    expect(discord({ ...credentials('discord'), id: 'discord-eu' }).id).toBe('discord-eu');

    expect(google(credentials('google'))).toMatchObject({
      id: 'google',
      issuer: 'https://accounts.google.com',
    });
  });
});
