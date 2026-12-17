// GitHub for the end-to-end suite, on localhost, so no test calls the real
// one. The app reaches it through E2E_GITHUB_ORIGIN, which src/lib/auth.ts
// gives `github()` as `baseUrl` and `apiUrl` (`<origin>/api`). It serves a
// token endpoint that checks the code, the redirect_uri, the PKCE verifier
// and the Basic client credentials, and the user APIs the provider reads,
// each answering only to the access token it issued. The app sends the
// browser to its authorize page, which stands in for the person signing in
// at GitHub and consenting, as whoever the spec named with POST /next.
import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

const origin = new URL(process.env['GITHUB_ORIGIN'] ?? 'http://localhost:3103');
const clientId = process.env['GITHUB_CLIENT_ID'] ?? '';
const clientSecret = process.env['GITHUB_CLIENT_SECRET'] ?? '';

interface Person {
  readonly email: string;
  readonly verified: boolean;
}

const people = new Map<string, Person>();
const codes = new Map<string, { subject: string; challenge: string; redirectUri: string }>();
const tokens = new Map<string, string>();
let next: string | null = null;
let counter = 0;

const json = (response: ServerResponse, body: unknown, status = 200) => {
  response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
};

async function text(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];

  for await (const chunk of request) chunks.push(chunk as Buffer);

  return Buffer.concat(chunks).toString('utf8');
}

function authorize(url: URL, response: ServerResponse): void {
  const redirectUri = url.searchParams.get('redirect_uri') ?? '';

  if (url.searchParams.get('client_id') !== clientId || next === null) {
    response.writeHead(400, { 'content-type': 'text/plain' }).end('unknown client or person');

    return;
  }

  const code = `code-${++counter}`;

  codes.set(code, {
    subject: next,
    challenge: url.searchParams.get('code_challenge') ?? '',
    redirectUri,
  });

  const back = new URL(redirectUri);

  back.searchParams.set('code', code);
  back.searchParams.set('state', url.searchParams.get('state') ?? '');

  // Like GitHub, send the browser back only to a callback the app registered:
  // here, the app on localhost.
  const location = back.href;
  const host = new URL(location).hostname;

  if (host !== 'localhost') {
    response.writeHead(400, { 'content-type': 'text/plain' }).end('callback is not registered');

    return;
  }

  response.writeHead(302, { location }).end();
}

async function token(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const form = new URLSearchParams(await text(request));
  const code = form.get('code') ?? '';
  const pending = codes.get(code);
  const verifier = form.get('code_verifier') ?? '';
  const basic = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`;

  codes.delete(code);

  if (
    !pending ||
    form.get('redirect_uri') !== pending.redirectUri ||
    createHash('sha256').update(verifier).digest('base64url') !== pending.challenge ||
    request.headers.authorization !== basic
  ) {
    // GitHub answers a refused code with a 200 and an `error`.
    json(response, { error: 'bad_verification_code' });

    return;
  }

  const accessToken = `access-${++counter}`;

  tokens.set(accessToken, pending.subject);
  json(response, { access_token: accessToken, token_type: 'bearer' });
}

function api(request: IncomingMessage, path: string, response: ServerResponse): void {
  const held = (request.headers.authorization ?? '').replace(/^Bearer /u, '');
  const subject = tokens.get(held);
  const person = subject === undefined ? undefined : people.get(subject);

  if (subject === undefined || !person) {
    json(response, { message: 'Bad credentials' }, 401);

    return;
  }

  // The profile address is whatever the person typed; the provider never reads it.
  if (path === '/api/user')
    json(response, { id: Number(subject), login: 'octocat', email: 'typed@example.com' });
  else if (path === '/api/user/emails')
    json(response, [{ email: person.email, primary: true, verified: person.verified }]);
  else json(response, { message: 'Not Found' }, 404);
}

createServer((request, response) => {
  const url = new URL(request.url ?? '/', origin);
  const route = `${request.method ?? 'GET'} ${url.pathname}`;

  if (route === 'GET /health') {
    response.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
  } else if (route === 'POST /next') {
    // The spec names who signs in at GitHub next: a numeric subject and its address.
    const subject = url.searchParams.get('subject') ?? '';

    people.set(subject, {
      email: url.searchParams.get('email') ?? '',
      verified: url.searchParams.get('verified') !== 'false',
    });

    next = subject;
    response.writeHead(204).end();
  } else if (route === 'GET /login/oauth/authorize') {
    authorize(url, response);
  } else if (route === 'POST /login/oauth/access_token') {
    void token(request, response);
  } else if (request.method === 'GET' && url.pathname.startsWith('/api/')) {
    api(request, url.pathname, response);
  } else {
    json(response, { message: 'Not Found' }, 404);
  }
}).listen(Number(origin.port), 'localhost');
