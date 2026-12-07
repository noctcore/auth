// An app with the OAuth plugin and the named providers (google, github,
// discord) pointed at the in-memory fakes, next to the fixture OIDC provider
// as `acme`, plus helpers that walk a browser through a flow at one of them.
import type { StoredSession } from '../../src';
import { discord, github, google } from '../../src/plugins/oauth';
import {
  fakeDiscord,
  fakeGitHub,
  fakeGoogle,
  PROVIDER_CLIENT_ID,
  PROVIDER_CLIENT_SECRET,
  redirectUriFor,
} from './fixture-providers';
import { meta, oauthApp, type OAuthAppOptions } from './setup';

export type Named = 'google' | 'github' | 'discord';
export const NAMED: readonly Named[] = ['google', 'github', 'discord'];

type Session = StoredSession<Record<string, never>>;

const credentials = (provider: Named) => ({
  clientId: PROVIDER_CLIENT_ID,
  clientSecret: PROVIDER_CLIENT_SECRET,
  redirectUri: redirectUriFor(provider),
});

/** An app with every named provider on the fakes. */
export async function providersApp(options: Omit<OAuthAppOptions, 'providers'> = {}) {
  let now = () => Date.UTC(2026, 0, 1);
  const googleIdp = await fakeGoogle(() => now());
  const githubApi = fakeGitHub();
  const discordApi = fakeDiscord();

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    if (request.url.startsWith('https://accounts.google.com/')) return googleIdp.fetch(request);

    return (
      (await githubApi.handle(request)) ??
      (await discordApi.handle(request)) ??
      new Response('{"error":"not_found"}', { status: 404 })
    );
  };

  const app = await oauthApp({
    ...options,
    providers: [
      google(credentials('google')),
      github(credentials('github')),
      discord(credentials('discord')),
    ],
    plugin: { http: { fetch }, ...options.plugin },
  });

  now = () => app.clock.now();

  const approve = (provider: Named, url: string, subject: string) =>
    provider === 'google'
      ? googleIdp.approve(url, subject)
      : provider === 'github'
        ? githubApi.approve(url, subject)
        : discordApi.approve(url, subject);

  /** A whole sign-in at `provider` as `subject`. */
  async function signInWith(provider: Named, subject: string) {
    const request = await app.start({ provider });

    return app.finish(approve(provider, request.url, subject), app.cookieHeader(request), {
      provider,
    });
  }

  /** Links `subject` at `provider` to the signed-in user from inside the session. */
  async function linkWith(provider: Named, session: Session, subject: string) {
    const started = await app.auth.oauth.authorizeLink({ session, provider, meta: meta() });

    if (!started.ok) throw new Error(`authorizeLink failed: ${started.reason}`);

    return app.finish(
      approve(provider, started.value.url, subject),
      app.cookieHeader(started.value),
      { session, provider },
    );
  }

  /**
   * Puts a person at `provider` with this address and verified flag, in the
   * provider's own shape. GitHub: the address is the verified or unverified
   * primary; the profile address is another one.
   */
  function person(provider: Named, subject: string, email: string | null, verified: boolean) {
    if (provider === 'google') googleIdp.user(subject, { email, emailVerified: verified });
    else if (provider === 'github')
      githubApi.user(subject, {
        id: Number(subject),
        email: 'profile@example.com',
        emails: email === null ? [] : [{ email, primary: true, verified }],
      });
    else discordApi.user(subject, { id: subject, email, verified });
  }

  return { ...app, googleIdp, githubApi, discordApi, approve, signInWith, linkWith, person };
}

export type ProvidersApp = Awaited<ReturnType<typeof providersApp>>;
