// GitHub, Discord and Google in memory, served through the `fetch` the plugin
// is handed, so no test calls a real provider. GitHub and Discord are plain
// OAuth 2 servers: a token endpoint that checks the code, the redirect_uri,
// the PKCE verifier and the Basic client credentials, and the user APIs the
// providers read (`/user` and `/user/emails`; `/users/@me`), each answering
// only to the access token it issued. Google is the OIDC fixture at Google's
// issuer. `approve` stands in for the person consenting at the provider.
import { codeChallenge } from '../../src/plugins/oauth';
import { fixtureIdp, type FixtureIdp } from './fixture-idp';

export const PROVIDER_CLIENT_ID = 'named-client';
export const PROVIDER_CLIENT_SECRET = 'named-client-secret';
export const redirectUriFor = (provider: string) => `https://app.example/auth/callback/${provider}`;

/** An address on a GitHub account, as `/user/emails` lists it. */
export interface GitHubEmail {
  readonly email: string;
  readonly primary: boolean;
  readonly verified: boolean;
}

export interface GitHubUser {
  readonly id: unknown;
  readonly login?: string;
  /** The public profile address: whatever the person typed, verified or not. */
  readonly email?: string | null;
  readonly emails?: readonly GitHubEmail[];
  /** The status `/user/emails` answers with instead of the list (a missing scope, an outage). */
  readonly emailsStatus?: number;
  /** The `/user/emails` body as it is, for a malformed answer. */
  readonly emailsRaw?: unknown;
}

export interface DiscordUser {
  readonly id: unknown;
  readonly username?: string;
  readonly email?: string | null;
  readonly verified?: unknown;
}

interface Pending {
  readonly subject: string;
  readonly challenge: string;
  readonly redirectUri: string;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

interface PlainServerSpec<U> {
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  /** GitHub answers a refused code with a 200 and an `error`, Discord with a 400. */
  readonly errorStatus: number;
  readonly tokenType: string;
  /** The `iss` the provider puts on its authorization response, or null. */
  readonly issuer: string | null;
  /** The answer of a user API path for the person behind the access token, or null for not found. */
  /** The JSON body, a whole `Response`, or null for not found. */
  readonly api: (path: string, user: U) => unknown;
  readonly apiOrigin: string;
}

/** A plain OAuth 2 provider with a user API. */
function plainServer<U>(spec: PlainServerSpec<U>) {
  const users = new Map<string, U>();
  const codes = new Map<string, Pending>();
  const tokens = new Map<string, string>();
  const requests: Array<{ method: string; url: string; headers: Headers }> = [];
  let counter = 0;

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const code = form.get('code') ?? '';
    const pending = codes.get(code);
    const refuse = (error: string) => json({ error }, spec.errorStatus);

    codes.delete(code);

    if (!pending) return refuse('bad_verification_code');
    if (form.get('grant_type') !== 'authorization_code') return refuse('unsupported_grant_type');
    if (form.get('redirect_uri') !== pending.redirectUri) return refuse('redirect_uri_mismatch');
    if (codeChallenge(form.get('code_verifier') ?? '') !== pending.challenge)
      return refuse('invalid_grant');

    const expected = `Basic ${btoa(`${PROVIDER_CLIENT_ID}:${PROVIDER_CLIENT_SECRET}`)}`;

    if (request.headers.get('authorization') !== expected) return refuse('invalid_client');

    const accessToken = `access-${++counter}`;

    tokens.set(accessToken, pending.subject);

    return json({ access_token: accessToken, token_type: spec.tokenType, scope: 'x' });
  }

  function api(request: Request): Response {
    const auth = request.headers.get('authorization') ?? '';
    const subject = auth.startsWith('Bearer ') ? tokens.get(auth.slice(7)) : undefined;
    const user = subject === undefined ? undefined : users.get(subject);

    if (!user) return json({ message: 'Bad credentials' }, 401);

    const body = spec.api(new URL(request.url).pathname, user);

    if (body instanceof Response) return body;

    return body === null ? json({ message: 'Not Found' }, 404) : json(body);
  }

  /** Answers a request for this provider, or null when it is not one. */
  async function handle(request: Request): Promise<Response | null> {
    if (request.url === spec.tokenEndpoint && request.method === 'POST') {
      requests.push({ method: request.method, url: request.url, headers: request.headers });

      return token(request);
    }

    if (request.url.startsWith(`${spec.apiOrigin}/`)) {
      requests.push({ method: request.method, url: request.url, headers: request.headers });

      return api(request);
    }

    return null;
  }

  /** The person signs in as `subject` and consents: the callback query. */
  function approve(authorizationUrl: string, subject: string): URLSearchParams {
    const url = new URL(authorizationUrl);

    if (`${url.origin}${url.pathname}` !== spec.authorizationEndpoint)
      throw new Error(`not this provider's authorization URL: ${authorizationUrl}`);

    const code = `code-${++counter}`;

    codes.set(code, {
      subject,
      challenge: url.searchParams.get('code_challenge') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
    });

    return new URLSearchParams({
      code,
      state: url.searchParams.get('state') ?? '',
      ...(spec.issuer === null ? {} : { iss: spec.issuer }),
    });
  }

  return {
    users,
    requests,
    handle,
    approve,
    /** Adds or changes a person at the provider. */
    user: (subject: string, user: U) => users.set(subject, user),
  };
}

/**
 * GitHub: the subject is the numeric id; `approve` takes it as a string.
 * `bases` moves it to another host (a GitHub Enterprise Server, a stand-in):
 * `web` for the OAuth endpoints, `api` for the REST API.
 */
export function fakeGitHub(
  bases: { readonly web: string; readonly api: string } = {
    web: 'https://github.com',
    api: 'https://api.github.com',
  },
) {
  const apiPath = new URL(bases.api).pathname.replace(/\/+$/u, '');

  return plainServer<GitHubUser>({
    authorizationEndpoint: `${bases.web}/login/oauth/authorize`,
    tokenEndpoint: `${bases.web}/login/oauth/access_token`,
    errorStatus: 200,
    tokenType: 'bearer',
    issuer: null,
    apiOrigin: bases.api,
    api: (fullPath, user) => {
      const path = fullPath.slice(apiPath.length);

      if (path === '/user')
        return { id: user.id, login: user.login ?? 'octocat', email: user.email ?? null };
      if (path !== '/user/emails') return null;
      if (user.emailsStatus !== undefined) return json({ message: 'refused' }, user.emailsStatus);

      return user.emailsRaw ?? (user.emails ?? []).map((entry) => ({ ...entry, visibility: null }));
    },
  });
}

/** Discord; `base` moves every endpoint and the `iss` it sends to another host (a stand-in). */
export function fakeDiscord(base = 'https://discord.com') {
  const basePath = new URL(base).pathname.replace(/\/+$/u, '');

  return plainServer<DiscordUser>({
    authorizationEndpoint: `${base}/oauth2/authorize`,
    tokenEndpoint: `${base}/api/oauth2/token`,
    errorStatus: 400,
    tokenType: 'Bearer',
    issuer: base,
    apiOrigin: `${base}/api/v10`,
    api: (path, user) =>
      path === `${basePath}/api/v10/users/@me`
        ? {
            id: user.id,
            username: user.username ?? 'wumpus',
            ...(user.email === undefined ? {} : { email: user.email }),
            ...(user.verified === undefined ? {} : { verified: user.verified }),
          }
        : null,
  });
}

/** Google: the OIDC fixture at Google's issuer, with the named client. */
export function fakeGoogle(now: () => number): Promise<FixtureIdp> {
  return fixtureIdp({
    now,
    issuer: 'https://accounts.google.com',
    clientId: PROVIDER_CLIENT_ID,
    clientSecret: PROVIDER_CLIENT_SECRET,
  });
}

export type FakeGitHub = ReturnType<typeof fakeGitHub>;
export type FakeDiscord = ReturnType<typeof fakeDiscord>;
