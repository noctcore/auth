// GitHub for the end-to-end test, served through the fetch the app hands the
// OAuth plugin (OAUTH_FETCH), so the test never calls the real GitHub: a token
// endpoint that checks the code, the redirect_uri, the PKCE verifier and the
// Basic client credentials, and the user APIs the provider reads, each
// answering only to the access token it issued. `approve` stands in for the
// person consenting at GitHub.
import { createHash } from 'node:crypto';

export const CLIENT_ID = 'example-github-client';
export const CLIENT_SECRET = 'example-github-client-secret';

const AUTHORIZE = 'https://github.com/login/oauth/authorize';
const TOKEN = 'https://github.com/login/oauth/access_token';

interface Person {
  readonly email: string;
  readonly verified: boolean;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

export function fixtureGitHub() {
  const people = new Map<string, Person>();
  const codes = new Map<string, { subject: string; challenge: string; redirectUri: string }>();
  const tokens = new Map<string, string>();
  let counter = 0;

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());
    const code = form.get('code') ?? '';
    const pending = codes.get(code);
    const verifier = form.get('code_verifier') ?? '';
    const basic = `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`;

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

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const { url, method } = request;

    if (url === TOKEN && method === 'POST') return token(request);

    if (url.startsWith('https://api.github.com/')) {
      const held = (request.headers.get('authorization') ?? '').replace(/^Bearer /u, '');
      const subject = tokens.get(held);
      const person = subject === undefined ? undefined : people.get(subject);

      if (subject === undefined || !person) return json({ message: 'Bad credentials' }, 401);
      if (url === 'https://api.github.com/user')
        // The profile address is whatever the person typed; the provider never reads it.
        return json({ id: Number(subject), login: 'octocat', email: 'typed@example.com' });
      if (url === 'https://api.github.com/user/emails')
        return json([{ email: person.email, primary: true, verified: person.verified }]);
    }

    return json({ error: 'not_found' }, 404);
  };

  return {
    fetch,
    /** A person at GitHub; subjects are numeric ids. */
    person(subject: string, email: string, verified = true) {
      people.set(subject, { email, verified });
    },
    /** The person signs in at GitHub as `subject` and consents: the callback query. */
    approve(authorizationUrl: string, subject: string): URLSearchParams {
      const url = new URL(authorizationUrl);

      if (`${url.origin}${url.pathname}` !== AUTHORIZE) throw new Error("not GitHub's URL");

      const code = `code-${++counter}`;

      codes.set(code, {
        subject,
        challenge: url.searchParams.get('code_challenge') ?? '',
        redirectUri: url.searchParams.get('redirect_uri') ?? '',
      });

      return new URLSearchParams({ code, state: url.searchParams.get('state') ?? '' });
    },
  };
}
