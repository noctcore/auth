// Google, GitHub and Discord for the end-to-end test, served through the
// `fetch` the app hands the plugin, so the test never calls a real provider.
// Google is the test identity provider from @noctcore/auth/testing at
// Google's issuer, signing RS256 as Google does. GitHub and
// Discord are plain OAuth 2 servers: a token endpoint that checks the code,
// the redirect_uri, the PKCE verifier and the Basic client credentials, and
// the user APIs the providers read, each answering only to the access token
// it issued. `approve` stands in for the person consenting at the provider.
import { createHash } from 'node:crypto';
import { testOidcProvider, type TestOidcUser } from '@noctcore/auth/testing';

export const NAMED_CLIENT_ID = 'example-named-client';
export const NAMED_CLIENT_SECRET = 'example-named-client-secret';

export type Named = 'google' | 'github' | 'discord';

interface Person {
  readonly email: string;
  readonly verified: boolean;
}

interface Pending {
  readonly subject: string;
  readonly challenge: string;
  readonly redirectUri: string;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const ENDPOINTS = {
  github: {
    authorize: 'https://github.com/login/oauth/authorize',
    token: 'https://github.com/login/oauth/access_token',
  },
  discord: {
    authorize: 'https://discord.com/oauth2/authorize',
    token: 'https://discord.com/api/oauth2/token',
  },
} as const;

/** `now` is ms since the epoch, the clock Google's ID tokens are stamped with. */
export function fixtureProviders(now: () => number) {
  const google = testOidcProvider({
    issuer: 'https://accounts.google.com',
    clientId: NAMED_CLIENT_ID,
    clientSecret: NAMED_CLIENT_SECRET,
    now,
  });

  const googlePeople = new Map<string, TestOidcUser>();

  const people = { github: new Map<string, Person>(), discord: new Map<string, Person>() };
  const codes = new Map<string, Pending & { provider: 'github' | 'discord' }>();
  const tokens = new Map<string, { provider: 'github' | 'discord'; subject: string }>();
  let counter = 0;

  async function token(provider: 'github' | 'discord', request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const code = form.get('code') ?? '';
    const pending = codes.get(code);
    const verifier = form.get('code_verifier') ?? '';
    const basic = `Basic ${Buffer.from(`${NAMED_CLIENT_ID}:${NAMED_CLIENT_SECRET}`).toString('base64')}`;

    codes.delete(code);

    if (
      pending?.provider !== provider ||
      form.get('redirect_uri') !== pending.redirectUri ||
      createHash('sha256').update(verifier).digest('base64url') !== pending.challenge ||
      request.headers.get('authorization') !== basic
    )
      // GitHub answers a refused code with a 200 and an `error`.
      return json({ error: 'bad_verification_code' }, provider === 'github' ? 200 : 400);

    const accessToken = `access-${++counter}`;

    tokens.set(accessToken, { provider, subject: pending.subject });

    return json({
      access_token: accessToken,
      token_type: provider === 'github' ? 'bearer' : 'Bearer',
    });
  }

  /** The person behind the request's access token at `provider`, or null. */
  function caller(provider: 'github' | 'discord', request: Request) {
    const auth = request.headers.get('authorization') ?? '';
    const held = tokens.get(auth.replace(/^Bearer /u, ''));

    if (held?.provider !== provider) return null;

    const person = people[provider].get(held.subject);

    return person ? { subject: held.subject, ...person } : null;
  }

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const { url, method } = request;

    if (url.startsWith('https://accounts.google.com/')) return google.fetch(request);
    if (url === ENDPOINTS.github.token && method === 'POST') return token('github', request);
    if (url === ENDPOINTS.discord.token && method === 'POST') return token('discord', request);

    if (url.startsWith('https://api.github.com/')) {
      const person = caller('github', request);

      if (!person) return json({ message: 'Bad credentials' }, 401);
      if (url === 'https://api.github.com/user')
        // The profile address is whatever the person typed; the provider never reads it.
        return json({ id: Number(person.subject), login: 'octocat', email: 'typed@example.com' });
      if (url === 'https://api.github.com/user/emails')
        return json([{ email: person.email, primary: true, verified: person.verified }]);
    }

    if (url === 'https://discord.com/api/v10/users/@me') {
      const person = caller('discord', request);

      if (!person) return json({ message: '401: Unauthorized' }, 401);

      return json({
        id: person.subject,
        username: 'wumpus',
        email: person.email,
        verified: person.verified,
      });
    }

    return json({ error: 'not_found' }, 404);
  };

  /** The person signs in at `provider` as `subject` and consents: the callback query. */
  function approve(provider: Named, authorizationUrl: string, subject: string): URLSearchParams {
    if (provider === 'google')
      return google.approve(authorizationUrl, googlePeople.get(subject) ?? { sub: subject })
        .searchParams;

    const url = new URL(authorizationUrl);

    if (`${url.origin}${url.pathname}` !== ENDPOINTS[provider].authorize)
      throw new Error(`not ${provider}'s authorization URL`);

    const code = `code-${++counter}`;

    codes.set(code, {
      provider,
      subject,
      challenge: url.searchParams.get('code_challenge') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
    });

    return new URLSearchParams({
      code,
      state: url.searchParams.get('state') ?? '',
      // Discord names itself on every authorization response (RFC 9207).
      ...(provider === 'discord' ? { iss: 'https://discord.com' } : {}),
    });
  }

  return {
    fetch,
    approve,
    /** A person at `provider`; GitHub and Discord subjects are numeric ids. */
    person(provider: Named, subject: string, email: string, verified = true) {
      if (provider === 'google')
        googlePeople.set(subject, { sub: subject, email, emailVerified: verified });
      else people[provider].set(subject, { email, verified });
    },
  };
}
