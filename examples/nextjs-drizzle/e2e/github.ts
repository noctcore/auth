// GitHub for the end-to-end suite, run inside the test process. The app
// (started with E2E_GITHUB_ORIGIN, see src/lib/oauth-fetch.ts) sends its
// server-side calls here: a token endpoint that checks the code, the
// redirect_uri, the PKCE verifier and the Basic client credentials, and the
// user APIs the provider reads, each answering only to the access token it
// issued. The browser's visit to GitHub's authorization page is caught by
// Playwright (`consentAs`), which stands in for the person signing in at
// GitHub and consenting.
import { createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { Page } from '@playwright/test';
import { APP_ORIGIN, GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, GITHUB_ORIGIN } from './settings';

const AUTHORIZE = 'https://github.com/login/oauth/authorize';
const AUTHORIZE_PAGE = /^https:\/\/github\.com\/login\/oauth\/authorize\?/u;

interface Person {
  readonly email: string;
  readonly verified: boolean;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

export function standInGitHub() {
  const people = new Map<string, Person>();
  const codes = new Map<string, { subject: string; challenge: string; redirectUri: string }>();
  const tokens = new Map<string, string>();
  let counter = 0;
  let server: Server | undefined;

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const code = form.get('code') ?? '';
    const pending = codes.get(code);
    const verifier = form.get('code_verifier') ?? '';
    const basic = `Basic ${Buffer.from(`${GITHUB_CLIENT_ID}:${GITHUB_CLIENT_SECRET}`).toString('base64')}`;

    codes.delete(code);

    if (
      !pending ||
      form.get('redirect_uri') !== pending.redirectUri ||
      createHash('sha256').update(verifier).digest('base64url') !== pending.challenge ||
      request.headers.get('authorization') !== basic
    )
      // GitHub answers a refused code with a 200 and an `error`.
      return json({ error: 'bad_verification_code' });

    const accessToken = `access-${++counter}`;

    tokens.set(accessToken, pending.subject);

    return json({ access_token: accessToken, token_type: 'bearer' });
  }

  /** The person consents at GitHub as `subject`: the callback query for this authorization URL. */
  function approve(authorizationUrl: string, subject: string): URLSearchParams {
    const url = new URL(authorizationUrl);
    const code = `code-${++counter}`;

    codes.set(code, {
      subject,
      challenge: url.searchParams.get('code_challenge') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
    });

    return new URLSearchParams({ code, state: url.searchParams.get('state') ?? '' });
  }

  /** One request the app sent, at `<stand-in>/<host>/<path>`. */
  async function answer(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);

    if (pathname === '/github.com/login/oauth/access_token' && request.method === 'POST')
      return token(request);

    const held = (request.headers.get('authorization') ?? '').replace(/^Bearer /u, '');
    const subject = tokens.get(held);
    const person = subject === undefined ? undefined : people.get(subject);

    if (subject === undefined || !person) return json({ message: 'Bad credentials' }, 401);

    if (pathname === '/api.github.com/user')
      // The profile address is whatever the person typed; the provider never reads it.
      return json({ id: Number(subject), login: 'octocat', email: 'typed@example.com' });

    if (pathname === '/api.github.com/user/emails')
      return json([{ email: person.email, primary: true, verified: person.verified }]);

    return json({ message: 'Not Found' }, 404);
  }

  return {
    approve,

    /** Listens on GITHUB_ORIGIN's port. */
    async start(): Promise<void> {
      server = createServer((incoming, outgoing) => {
        const chunks: Buffer[] = [];

        incoming.on('data', (chunk: Buffer) => chunks.push(chunk));

        incoming.on('end', () => {
          const headers = new Headers();

          for (const [name, value] of Object.entries(incoming.headers))
            if (typeof value === 'string') headers.set(name, value);

          const request = new Request(new URL(incoming.url ?? '/', GITHUB_ORIGIN), {
            method: incoming.method ?? 'GET',
            headers,
            ...(chunks.length === 0 ? {} : { body: Buffer.concat(chunks) }),
          });

          void answer(request).then(async (response) => {
            outgoing.writeHead(response.status, { 'content-type': 'application/json' });
            outgoing.end(await response.text());
          });
        });
      });

      await new Promise<void>((resolve) =>
        server?.listen(Number(new URL(GITHUB_ORIGIN).port), 'localhost', resolve),
      );
    },

    async stop(): Promise<void> {
      await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
    },

    /** A person at GitHub; subjects are numeric ids. */
    person(subject: string, email: string, verified = true): void {
      people.set(subject, { email, verified });
    },

    /**
     * From now on, this page's visits to GitHub's authorization page are
     * answered as if `subject` signed in there and consented: a redirect back
     * to the app's callback with a code and the state.
     */
    async consentAs(page: Page, subject: string): Promise<void> {
      /** The callback URL GitHub would send the browser to after consent. */
      const consent = (authorizationUrl: string): string => {
        const url = new URL(authorizationUrl);
        const back = new URL(url.searchParams.get('redirect_uri') ?? '');

        for (const [name, value] of approve(authorizationUrl, subject))
          back.searchParams.set(name, value);

        return back.href;
      };

      await page.unrouteAll();

      // A page that navigates to GitHub itself (the link action's redirect).
      await page.route(AUTHORIZE_PAGE, (route) =>
        route.fulfill({ status: 302, headers: { location: consent(route.request().url()) } }),
      );

      // A redirect to GitHub from the sign-in start route is followed by the
      // browser without the route above seeing it, so this one answers for
      // the app: the app's own response, its state cookie included, with the
      // Location moved on to the callback.
      await page.route(`${APP_ORIGIN}/auth/oauth/github`, async (route) => {
        const response = await route.fetch({ maxRedirects: 0 });
        const location = response.headers()['location'] ?? '';

        if (!location.startsWith(`${AUTHORIZE}?`)) return route.fulfill({ response });

        return route.fulfill({
          response,
          headers: { ...response.headers(), location: consent(location) },
        });
      });
    },
  };
}
