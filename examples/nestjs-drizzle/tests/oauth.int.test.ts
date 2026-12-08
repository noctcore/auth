// Sign-in through GitHub and linking, end to end on a real PostgreSQL, with
// the provider accounts in the Drizzle store. GitHub is the fixture in
// fixture-github.ts, reached through the fetch the app hands the plugin.
import type { INestApplication } from '@nestjs/common';
import type { RecordingMailer } from '@noctcore/auth/testing';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Browser } from './support';
import { bootApp } from './support';
import {
  databaseUrl,
  newBrowser,
  PASSWORD,
  signUp,
  testDatabase,
  verificationCode,
} from './support-db';
import { CLIENT_ID, CLIENT_SECRET, fixtureGitHub } from './fixture-github';

describe.skipIf(!databaseUrl)('NestJS with Drizzle: GitHub sign-in and linking', () => {
  const database = testDatabase();
  const github = fixtureGitHub();
  let app: INestApplication;
  let mailer: RecordingMailer;
  let subject = Date.now();

  beforeAll(async () => {
    ({ app, mailer } = await bootApp(
      {
        DATABASE_URL: databaseUrl,
        GITHUB_CLIENT_ID: CLIENT_ID,
        GITHUB_CLIENT_SECRET: CLIENT_SECRET,
      },
      github.fetch,
    ));
  });

  afterAll(async () => {
    await app.close();
    await database.close();
  });

  /** A new GitHub user id. */
  const nextSubject = () => String(++subject);

  /** Starts at the app, consents at GitHub as `who`, and returns the callback answer. */
  async function signIn(browser: Browser, who: string) {
    const start = await browser.send('GET', '/auth/oauth/github?returnTo=%2Fsettings');

    expect(start.status).toBe(302);
    expect(start.location).toMatch(/^https:\/\/github\.com\/login\/oauth\/authorize\?/u);

    const params = github.approve(start.location ?? '', who);

    return browser.send('GET', `/auth/oauth/github/callback?${params}`);
  }

  it('signs up a new person with a vouched address and keeps their only sign-in method', async () => {
    const browser = newBrowser(app);
    const email = database.email('octo');
    const who = nextSubject();

    github.person(who, email);

    expect(await signIn(browser, who)).toMatchObject({ status: 302, location: '/settings' });
    expect(browser.cookies.has('session')).toBe(true);

    expect((await browser.send('GET', '/account/me')).body).toMatchObject({
      user: { email, emailVerified: true },
    });

    expect((await browser.send('GET', '/account/providers')).body).toEqual({
      accounts: [{ provider: 'github', createdAt: expect.any(Number) as number }],
    });

    // A second sign-in finds the same account by GitHub's user id.
    const again = newBrowser(app);

    expect(await signIn(again, who)).toMatchObject({ location: '/settings' });
    expect((await again.send('GET', '/account/me')).body).toMatchObject({ user: { email } });

    // No password and no other provider: unlinking would lock the account out.
    expect(await browser.send('POST', '/account/providers/github/unlink')).toMatchObject({
      status: 409,
      body: { error: { code: 'last_sign_in_method' } },
    });
  });

  it('refuses a sign-up from an address GitHub does not vouch for', async () => {
    const browser = newBrowser(app);
    const who = nextSubject();

    github.person(who, database.email('unvouched'), false);

    expect(await signIn(browser, who)).toMatchObject({
      status: 302,
      location: '/sign-in?error=oauth_failed',
    });

    expect(browser.cookies.has('session')).toBe(false);
  });

  it("refuses the attacker's callback in another browser (login CSRF)", async () => {
    const attacker = newBrowser(app);
    const victim = newBrowser(app);
    const who = nextSubject();

    github.person(who, database.email('mallory'));

    const start = await attacker.send('GET', '/auth/oauth/github');
    const params = github.approve(start.location ?? '', who);
    const answer = await victim.send('GET', `/auth/oauth/github/callback?${params}`);

    expect(answer).toMatchObject({ status: 302, location: '/sign-in?error=oauth_failed' });
    expect(victim.cookies.has('session')).toBe(false);
  });

  it('links a password account by its address only once that address is verified', async () => {
    const email = database.email('owner');
    const owner = newBrowser(app);

    await owner.send('GET', '/auth/session');
    await owner.send('POST', '/auth/register', { email, password: PASSWORD });

    const who = nextSubject();

    github.person(who, email);

    // Nobody proved they own the local address yet: a sign-in through GitHub
    // with it would hand the account to whoever registered it first.
    const early = newBrowser(app);

    expect(await signIn(early, who)).toMatchObject({
      status: 302,
      location: '/sign-in?error=oauth_link_required',
    });

    expect(early.cookies.has('session')).toBe(false);

    // Verified on both sides (`autoLink`, on by default): the same account,
    // and its owner gets a mail about the new sign-in method.
    await owner.send('POST', '/auth/login', { email, password: PASSWORD });

    await owner.send('POST', '/account/verify-email', {
      code: await verificationCode(mailer, email),
    });

    const later = newBrowser(app);

    expect(await signIn(later, who)).toMatchObject({ status: 302, location: '/settings' });
    expect((await later.send('GET', '/account/me')).body).toMatchObject({ user: { email } });
    expect(mailer.last('provider-linked')?.to).toBe(email);
  });

  it('links GitHub to a signed-in password account and unlinks it again', async () => {
    const email = database.email('linker');
    const browser = await signUp(app, mailer, email);
    const who = nextSubject();

    const started = await browser.send('POST', '/account/providers/github/link');

    expect(started.status).toBe(201);

    // GitHub gives another address: linking from a session never reads it.
    github.person(who, database.email('elsewhere'), false);

    const params = github.approve(String(started.body['url']), who);
    const linked = await browser.send('GET', `/auth/oauth/github/callback?${params}`);

    expect(linked.status).toBe(302);
    expect(linked.location).not.toMatch(/error/u);

    expect((await browser.send('GET', '/account/providers')).body['accounts']).toHaveLength(1);

    // The same GitHub account can belong to one user only.
    const other = await signUp(app, mailer, database.email('second'));
    const again = await other.send('POST', '/account/providers/github/link');
    const params2 = github.approve(String(again.body['url']), who);

    expect((await other.send('GET', `/auth/oauth/github/callback?${params2}`)).location).toBe(
      '/sign-in?error=oauth_account_in_use',
    );

    expect(await browser.send('POST', '/account/providers/github/unlink')).toMatchObject({
      status: 201,
      body: { unlinked: true },
    });

    expect((await browser.send('GET', '/account/providers')).body['accounts']).toEqual([]);
  });
});
