// An OpenID Connect provider in memory, served through a `fetch` the plugin is
// handed: discovery, a key set, a token endpoint that checks the code, the
// redirect_uri, the PKCE verifier and the client secret, and ID tokens signed
// with a real RS256 key. `approve` stands in for the person consenting at the
// provider: it reads the authorization URL and returns the callback query.
//
// The token endpoint also takes the refresh grant, the way providers that
// rotate refresh tokens do: each use spends the refresh token and issues a
// new one, and presenting a spent one again revokes every refresh token of
// that person (reuse detection). `tweaks.rotate = false` keeps the refresh
// token (Google), `revoke` withdraws a person's grant, `tweaks.holdRefresh`
// holds each refresh answer until the test lets it go, and `tweaks.refreshDown`
// answers a refresh the provider never read (an outage).
import { encodeBase64urlNoPadding } from '@oslojs/encoding';
import { codeChallenge } from '../../src/plugins/oauth';

export const ISSUER = 'https://idp.example';
export const CLIENT_ID = 'client-1';
export const CLIENT_SECRET = 'client-secret-1';
export const REDIRECT_URI = 'https://app.example/auth/callback/acme';

export interface FixtureUser {
  readonly email?: string | null;
  readonly emailVerified?: unknown;
}

interface PendingCode {
  readonly subject: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
  readonly clientId: string;
}

const encoder = new TextEncoder();
const b64url = (value: unknown) => encodeBase64urlNoPadding(encoder.encode(JSON.stringify(value)));

export interface KeyPair {
  readonly privateKey: CryptoKey;
  readonly jwk: JsonWebKey & { kid: string };
}

const keyCache = new Map<string, Promise<KeyPair>>();

/** An RS256 key pair, made once per `kid` for the whole test run. */
export function rsaKey(kid = 'k1'): Promise<KeyPair> {
  const cached = keyCache.get(kid);

  if (cached) return cached;

  const made = (async () => {
    const pair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    );

    const exported = await crypto.subtle.exportKey('jwk', pair.publicKey);

    return {
      privateKey: pair.privateKey,
      jwk: {
        kty: 'RSA',
        n: String(exported.n),
        e: String(exported.e),
        kid,
        use: 'sig',
        alg: 'RS256',
      },
    };
  })();

  keyCache.set(kid, made);

  return made;
}

/** What signs with this key: RS256, PS256 or ES256, by the key's own algorithm. */
function signingParams({ algorithm: { name } }: CryptoKey) {
  if (name === 'RSA-PSS') return { name, saltLength: 32 };
  if (name === 'ECDSA') return { name, hash: 'SHA-256' };

  return { name };
}

/** Signs a JWT, with an RS256 key unless the test hands another. */
export async function signJwt(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
): Promise<string> {
  const data = `${b64url(header)}.${b64url(claims)}`;

  const signature = await crypto.subtle.sign(
    signingParams(privateKey),
    privateKey,
    encoder.encode(data),
  );

  return `${data}.${encodeBase64urlNoPadding(new Uint8Array(signature))}`;
}

export interface FixtureOptions {
  /** ms since the epoch: the app's clock, so `iat` and `exp` agree with it. */
  readonly now: () => number;
  readonly issuer?: string;
  readonly clientId?: string;
  readonly clientSecret?: string | null;
}

export async function fixtureIdp(options: FixtureOptions) {
  const issuer = options.issuer ?? ISSUER;
  const clientId = options.clientId ?? CLIENT_ID;
  const clientSecret = options.clientSecret === undefined ? CLIENT_SECRET : options.clientSecret;
  const key = await rsaKey();
  const users = new Map<string, FixtureUser>();
  const codes = new Map<string, PendingCode>();
  let counter = 0;

  /** Changes what the next answers say; each returns the default when left out. */
  const tweaks: {
    discovery?: ((document: Record<string, unknown>) => Record<string, unknown>) | undefined;
    keys?: ((keys: unknown[]) => unknown) | undefined;
    claims?: ((claims: Record<string, unknown>) => Record<string, unknown>) | undefined;
    header?: ((header: Record<string, unknown>) => Record<string, unknown>) | undefined;
    tokenResponse?: ((body: Record<string, unknown>) => Record<string, unknown>) | undefined;
    signWith?: CryptoKey | undefined;
    /** False: a refresh keeps the refresh token and sends none back. Default true. */
    rotate?: boolean | undefined;
    /** Awaited by each refresh before it is answered (after it is counted). */
    holdRefresh?: Promise<void> | undefined;
    /** Answers each refresh before the provider reads it (an outage): nothing is spent. */
    refreshDown?: (() => Response) | undefined;
    /**
     * Replaces the answer to a refresh the provider has done (a rotated
     * refresh token is spent by then): a changed body, or a whole `Response`
     * (an answer lost on the way back).
     */
    refreshResponse?:
      ((body: Record<string, unknown>) => Record<string, unknown> | Response) | undefined;
  } = {};

  /** The refresh tokens the provider accepts, to the subject each was issued to. */
  const grants = new Map<string, string>();
  /** Refresh tokens spent by a rotation, to their subject: presenting one again revokes the subject's. */
  const spent = new Map<string, string>();
  /** Every refresh request, with the refresh token it presented, in arrival order. */
  const refreshes: string[] = [];
  let rotations = 0;

  const requests: Array<{ method: string; url: string }> = [];

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });

  async function idToken(pending: PendingCode): Promise<string> {
    const user = users.get(pending.subject) ?? {};
    const now = Math.floor(options.now() / 1000);

    const claims: Record<string, unknown> = {
      iss: issuer,
      sub: pending.subject,
      aud: pending.clientId,
      iat: now,
      exp: now + 600,
      nonce: pending.nonce,
      ...(user.email === null || user.email === undefined ? {} : { email: user.email }),
      ...(user.emailVerified === undefined ? {} : { email_verified: user.emailVerified }),
    };

    const header = { alg: 'RS256', kid: key.jwk.kid, typ: 'JWT' };

    return signJwt(
      tweaks.signWith ?? key.privateKey,
      tweaks.header ? tweaks.header(header) : header,
      tweaks.claims ? tweaks.claims(claims) : claims,
    );
  }

  /** Withdraws every refresh token of `subject`, as a person revoking the app at the provider. */
  function revoke(subject: string): void {
    for (const [token, owner] of grants) if (owner === subject) grants.delete(token);
  }

  function clientRefused(request: Request, form: URLSearchParams): Response | null {
    if (clientSecret !== null) {
      const expected = `Basic ${btoa(`${clientId}:${clientSecret}`)}`;

      return request.headers.get('authorization') === expected
        ? null
        : json({ error: 'invalid_client' }, 401);
    }

    return form.get('client_id') === clientId ? null : json({ error: 'invalid_client' }, 401);
  }

  async function refresh(request: Request, form: URLSearchParams): Promise<Response> {
    const presented = form.get('refresh_token') ?? '';

    refreshes.push(presented);

    if (tweaks.holdRefresh) await tweaks.holdRefresh;
    if (tweaks.refreshDown) return tweaks.refreshDown();

    const client = clientRefused(request, form);

    if (client) return client;

    const subject = grants.get(presented);

    if (subject === undefined) {
      const reused = spent.get(presented);

      if (reused !== undefined) revoke(reused);

      return json({ error: 'invalid_grant' }, 400);
    }

    const n = ++rotations;
    const rotate = tweaks.rotate ?? true;

    const body: Record<string, unknown> = {
      access_token: `access-${subject}-r${n}`,
      token_type: 'Bearer',
      expires_in: 3600,
    };

    if (rotate) {
      grants.delete(presented);
      spent.set(presented, subject);
      grants.set(`refresh-${subject}-r${n}`, subject);
      body['refresh_token'] = `refresh-${subject}-r${n}`;
    }

    const answer = tweaks.refreshResponse ? tweaks.refreshResponse(body) : body;

    return answer instanceof Response ? answer : json(answer);
  }

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());

    if (form.get('grant_type') === 'refresh_token') return refresh(request, form);

    const code = form.get('code') ?? '';
    const pending = codes.get(code);

    codes.delete(code);

    if (!pending) return json({ error: 'invalid_grant' }, 400);
    if (form.get('grant_type') !== 'authorization_code')
      return json({ error: 'unsupported_grant_type' }, 400);
    if (form.get('redirect_uri') !== pending.redirectUri)
      return json({ error: 'invalid_grant' }, 400);
    if (codeChallenge(form.get('code_verifier') ?? '') !== pending.challenge)
      return json({ error: 'invalid_grant' }, 400);

    const client = clientRefused(request, form);

    if (client) return client;

    grants.set(`refresh-${pending.subject}`, pending.subject);

    const body: Record<string, unknown> = {
      access_token: `access-${pending.subject}`,
      refresh_token: `refresh-${pending.subject}`,
      token_type: 'Bearer',
      expires_in: 3600,
      id_token: await idToken(pending),
    };

    return json(tweaks.tokenResponse ? tweaks.tokenResponse(body) : body);
  }

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    requests.push({ method: request.method, url: request.url });

    if (request.url === `${issuer}/.well-known/openid-configuration`) {
      const document: Record<string, unknown> = {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ['code'],
        code_challenge_methods_supported: ['S256'],
      };

      return json(tweaks.discovery ? tweaks.discovery(document) : document);
    }

    if (request.url === `${issuer}/jwks`) {
      const keys: unknown[] = [key.jwk];

      return json({ keys: tweaks.keys ? tweaks.keys(keys) : keys });
    }

    if (request.url === `${issuer}/token` && request.method === 'POST') return token(request);

    return json({ error: 'not_found' }, 404);
  };

  /**
   * The person at the provider signs in as `subject` and consents: the
   * callback query the provider would send the browser back with.
   */
  function approve(authorizationUrl: string, subject: string): URLSearchParams {
    const url = new URL(authorizationUrl);
    const code = `code-${++counter}`;

    codes.set(code, {
      subject,
      challenge: url.searchParams.get('code_challenge') ?? '',
      nonce: url.searchParams.get('nonce') ?? '',
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
      clientId: url.searchParams.get('client_id') ?? '',
    });

    return new URLSearchParams({ code, state: url.searchParams.get('state') ?? '' });
  }

  return {
    issuer,
    clientId,
    clientSecret,
    key,
    users,
    tweaks,
    requests,
    grants,
    refreshes,
    revoke,
    fetch,
    approve,
    /** Adds or changes a person at the provider. */
    user: (subject: string, user: FixtureUser) => users.set(subject, user),
  };
}

export type FixtureIdp = Awaited<ReturnType<typeof fixtureIdp>>;
