// A local OpenID Connect provider for the end-to-end test: discovery, a key
// set, a token endpoint that checks the code, the redirect_uri, the PKCE
// verifier and the client secret, and RS256 ID tokens. It is served through
// the `fetch` the app hands the plugin, so the test never calls a real
// provider. `approve` stands in for the person consenting at the provider.
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

export const ISSUER = 'https://idp.example';
export const CLIENT_ID = 'example-client';
export const CLIENT_SECRET = 'example-client-secret';

const b64url = (value: Buffer | string) => Buffer.from(value).toString('base64url');

interface Pending {
  readonly subject: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
}

export interface FixtureIdpOptions {
  /** Default `ISSUER`; Google's fixture is `https://accounts.google.com`. */
  readonly issuer?: string;
  readonly clientId?: string;
  readonly clientSecret?: string;
}

/** `now` is ms since the epoch, the clock the ID tokens are stamped with. */
export function fixtureIdp(now: () => number, options: FixtureIdpOptions = {}) {
  const issuer = options.issuer ?? ISSUER;
  const clientId = options.clientId ?? CLIENT_ID;
  const clientSecret = options.clientSecret ?? CLIENT_SECRET;
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

  const jwk = {
    ...(publicKey.export({ format: 'jwk' }) as object),
    kid: 'k1',
    use: 'sig',
    alg: 'RS256',
  };

  const people = new Map<string, { email: string; emailVerified: boolean }>();
  const codes = new Map<string, Pending>();
  let counter = 0;

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  function idToken(pending: Pending, key: KeyObject): string {
    const person = people.get(pending.subject);
    const seconds = Math.floor(now() / 1000);
    const header = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' }));

    const claims = b64url(
      JSON.stringify({
        iss: issuer,
        sub: pending.subject,
        aud: clientId,
        iat: seconds,
        exp: seconds + 300,
        nonce: pending.nonce,
        ...(person ? { email: person.email, email_verified: person.emailVerified } : {}),
      }),
    );

    return `${header}.${claims}.${b64url(sign('sha256', Buffer.from(`${header}.${claims}`), key))}`;
  }

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    if (request.url === `${issuer}/.well-known/openid-configuration`)
      return json({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        code_challenge_methods_supported: ['S256'],
      });

    if (request.url === `${issuer}/jwks`) return json({ keys: [jwk] });

    if (request.url === `${issuer}/token` && request.method === 'POST') {
      const form = new URLSearchParams(await request.text());
      const code = form.get('code') ?? '';
      const pending = codes.get(code);
      const verifier = form.get('code_verifier') ?? '';
      const basic = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`;

      codes.delete(code);

      if (
        !pending ||
        form.get('redirect_uri') !== pending.redirectUri ||
        createHash('sha256').update(verifier).digest('base64url') !== pending.challenge ||
        request.headers.get('authorization') !== basic
      )
        return json({ error: 'invalid_grant' }, 400);

      return json({
        access_token: `access-${pending.subject}`,
        token_type: 'Bearer',
        expires_in: 3600,
        id_token: idToken(pending, privateKey),
      });
    }

    return json({ error: 'not_found' }, 404);
  };

  /** The person signs in at the provider as `subject` and consents: the callback query. */
  function approve(authorizationUrl: string, subject: string): URLSearchParams {
    const url = new URL(authorizationUrl);
    const code = `code-${++counter}`;

    codes.set(code, {
      subject,
      challenge: url.searchParams.get('code_challenge') ?? '',
      nonce: url.searchParams.get('nonce') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
    });

    return new URLSearchParams({ code, state: url.searchParams.get('state') ?? '' });
  }

  return {
    fetch,
    approve,
    person: (subject: string, email: string, emailVerified = true) =>
      people.set(subject, { email, emailVerified }),
  };
}
