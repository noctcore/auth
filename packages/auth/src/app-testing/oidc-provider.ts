/**
 * `testOidcProvider`: an OpenID Connect provider in memory, for an app's
 * tests of "Sign in with ...": discovery, a key set, an authorization
 * endpoint that signs the configured person in and consents at once, and a
 * token endpoint that checks the code, the `redirect_uri`, the PKCE verifier
 * and the client, then answers with an ID token: RS256 by default, the one
 * algorithm `oidc()` accepts unless told otherwise, or ES256 with
 * `algorithm: 'ES256'`.
 *
 * - It answers `Request`s (`handle`, `fetch`) and never opens a socket. Its
 *   `provider()` is the plugin's generic `oidc()` over a client of its own
 *   whose `fetch` is `handle`, so the discovery, the code exchange and the ID
 *   token check are the real ones, and no request leaves the process.
 * - It also answers through its `fetch` alone, for an app that builds its
 *   provider with `oidc()` from an issuer, a client and a `fetch`: the
 *   discovery document names this provider's endpoints and the algorithm it
 *   signs with.
 * - The authorization endpoint is `approve`: given the authorization URL the
 *   app sent the browser to, it checks the request and returns the callback
 *   URL the provider would send the browser back to. A browser test answers
 *   the request to `/authorize` with a redirect there (a Playwright route),
 *   a test without a browser calls the app's callback with it.
 * - The code exchange runs in the auth the test process builds, with
 *   `allowTestHelpers: true` (an app started in the test process, as the
 *   starter kits' suites do): a server started on its own would have to read
 *   the flag from its environment, and under production it refuses the
 *   provider. A code carries what the token endpoint checks, under an HMAC
 *   from the seed; it is good for one minute, and the provider spends it.
 * - The keys are public: the RS256 key is a fixed RSA key published in
 *   test-rsa-key.ts, the ES256 key comes from `seed`. So a token it signs
 *   proves nothing to a real provider setup: there the key set is the real
 *   provider's, and the signature fails.
 * - It is a test helper (shared/test-helpers.ts): made under `NODE_ENV`
 *   production it throws, as does each of its requests and its provider's
 *   calls once `NODE_ENV` says production; `createAuth` refuses a config whose
 *   oauth plugin holds its provider in production or without
 *   `allowTestHelpers: true`.
 *
 * Guide: Build, "Testing your app"; Learn, "Account linking".
 */
import { sha256, sha512 } from '@oslojs/crypto/sha2';
import {
  decodeBase64urlIgnorePadding,
  decodeHex,
  encodeBase64urlNoPadding,
  encodeHexLowerCase,
} from '@oslojs/encoding';
import { assertHelperRuns, markTestHelper } from '../shared/test-helpers';
import { hmacSha256Base64url, secretsEqual } from '../crypto/hash';
import { generateToken } from '../crypto/random';
import { createHttp } from '../plugins/oauth/http';
import type { Jwk } from '../plugins/oauth/jwt';
import { oidc } from '../plugins/oauth/oidc';
import type { OAuthProvider, ProviderContext } from '../plugins/oauth/provider';
import { codeChallenge } from '../plugins/oauth/token';
import { systemClock } from '../ports/clock';
import { AuthConfigError } from '../shared/errors';
import { TEST_OIDC_RSA_KEY } from './test-rsa-key';

const HELPER = 'testOidcProvider';

/** The person who signs in at the test provider. */
export interface TestOidcUser {
  /** The stable id the provider gives the person: the ID token's `sub`. */
  readonly sub: string;
  /** Left out or null: the ID token has no `email`. */
  readonly email?: string | null;
  /** The ID token's `email_verified`. Default true when there is an email. */
  readonly emailVerified?: boolean;
  /**
   * More claims for the ID token (`name`, `groups`). The ones the protocol
   * fixes (`iss`, `sub`, `aud`, `iat`, `exp`, `nonce`, `email`,
   * `email_verified`) are the provider's and cannot be set here.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
}

/** The ID token signatures the test provider can make. */
export type TestOidcAlgorithm = 'RS256' | 'ES256';

export interface TestOidcProviderOptions {
  /** An https URL. Default `https://oidc.test`. */
  readonly issuer?: string;
  /** Default `test-client`. */
  readonly clientId?: string;
  /** Default `test-client-secret`; null for a public client (PKCE alone). */
  readonly clientSecret?: string | null;
  /**
   * How the ID token is signed. Default `RS256`, with the fixed test RSA key,
   * which an app's unchanged `oidc()` accepts; `ES256` with the P-256 key
   * `seed` derives, for a setup that allows ES256 (`algorithms` of `oidc()`).
   * The discovery document names the one in use.
   */
  readonly algorithm?: TestOidcAlgorithm;
  /** Derives the code key, and the ES256 signing key: the same seed, the same keys. Default `noctcore-test-oidc`. */
  readonly seed?: string;
  /** Who signs in until `setUser` says otherwise. Default `{ sub: 'test-user', email: 'test-user@example.test' }`. */
  readonly user?: TestOidcUser;
  /** ms since the epoch: the app's clock, so `iat`, `exp` and a code's minute agree with it. Default the system clock. */
  readonly now?: () => number;
}

export interface TestOidcProviderInput {
  /** Default `test-oidc`. */
  readonly id?: string;
  /** The app's callback for this provider, exactly as its routes serve it. */
  readonly redirectUri: string;
  /** Default `['openid', 'email']`. */
  readonly scopes?: readonly string[];
}

export interface TestOidcProvider {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string | null;
  /**
   * Answers a request to the provider: `GET /.well-known/openid-configuration`,
   * `GET /jwks` and `POST /token`; a 404 for anything else (`/authorize`
   * included: `approve` answers that one).
   */
  handle(request: Request): Promise<Response>;
  /** `handle` as a `fetch`, for a route interceptor or a client of your own. */
  readonly fetch: typeof globalThis.fetch;
  /** The person who signs in from now on. */
  setUser(user: TestOidcUser): void;
  /**
   * The authorization endpoint: the person at the provider signs in (as
   * `user`, default the one `setUser` named) and consents to
   * `authorizationUrl`, and this is the callback URL the browser is sent back
   * to, with `code`, `state` and `iss`. Throws when the URL is not a request
   * this provider accepts.
   */
  approve(authorizationUrl: string | URL, user?: TestOidcUser): URL;
  /** The provider for `oauth({ providers: [...] })`. */
  provider(input: TestOidcProviderInput): OAuthProvider;
  /** The public key set, as `/jwks` serves it. */
  jwks(): Promise<{ readonly keys: readonly Jwk[] }>;
}

/** What a code carries: everything the token endpoint checks, and who signed in. */
interface CodeClaims {
  readonly user: TestOidcUser;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly challenge: string;
  readonly nonce: string | null;
  readonly expiresAt: number;
}

interface SigningKey {
  readonly privateKey: CryptoKey;
  readonly jwk: Jwk & { readonly kid: string; readonly alg: TestOidcAlgorithm };
}

const encoder = new TextEncoder();
const CODE_TTL_MS = 60_000;
const ID_TOKEN_TTL_S = 600;
const PROTOCOL_CLAIMS = ['iss', 'sub', 'aud', 'iat', 'exp', 'nonce', 'email', 'email_verified'];

/** The order of the P-256 group. */
const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

/** PKCS #8 of a P-256 private key without its public half, up to the 32 bytes of the scalar. */
const P256_PKCS8_PREFIX = decodeHex(
  '304102010030130607' + '2a8648ce3d020106082a8648ce3d030107' + '042730250201010420',
);

/** A scalar in [1, n - 1] from the seed, with no retry to branch on: SHA-512 reduced mod n - 1, plus one. */
function scalarOf(seed: string): Uint8Array {
  const wide = BigInt(`0x${encodeHexLowerCase(sha512(encoder.encode(`es256:${seed}`)))}`);
  const scalar = (wide % (P256_ORDER - 1n)) + 1n;

  return decodeHex(scalar.toString(16).padStart(64, '0'));
}

/**
 * The RFC 7638 thumbprint of a public key: SHA-256 of its required members,
 * in lexicographic order, as JSON with no whitespace, base64url.
 */
export function jwkThumbprint(members: Readonly<Record<string, string>>): string {
  const json = `{${Object.keys(members)
    .sort()
    .map((name) => `${JSON.stringify(name)}:${JSON.stringify(members[name])}`)
    .join(',')}}`;

  return encodeBase64urlNoPadding(sha256(encoder.encode(json)));
}

/**
 * The fixed RSA key (test-rsa-key.ts), with its public JWK and a `kid` that
 * is the key's RFC 7638 thumbprint. Not a secret: tests may sign with it.
 */
export async function testOidcRsaKey(): Promise<SigningKey> {
  const { kty, n, e } = TEST_OIDC_RSA_KEY;

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    { ...TEST_OIDC_RSA_KEY },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );

  return {
    privateKey,
    jwk: { kty, n, e, kid: jwkThumbprint({ e, kty, n }), use: 'sig', alg: 'RS256' },
  };
}

/**
 * The ES256 key `seed` derives, with its public JWK and a `kid` that is the
 * key's RFC 7638 thumbprint. Not a secret: tests may sign with it.
 */
export async function testOidcKey(seed: string): Promise<SigningKey> {
  const pkcs8 = new Uint8Array([...P256_PKCS8_PREFIX, ...scalarOf(seed)]);

  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign'],
  );

  const exported = await crypto.subtle.exportKey('jwk', privateKey);
  const x = String(exported.x);
  const y = String(exported.y);
  const kid = jwkThumbprint({ crv: 'P-256', kty: 'EC', x, y });

  return {
    privateKey,
    jwk: { kty: 'EC', crv: 'P-256', x, y, kid, use: 'sig', alg: 'ES256' },
  };
}

const segment = (value: unknown) => encodeBase64urlNoPadding(encoder.encode(JSON.stringify(value)));

/** The WebCrypto parameters that sign with each algorithm's key. */
const SIGN_AS: Record<TestOidcAlgorithm, AlgorithmIdentifier | EcdsaParams> = {
  RS256: { name: 'RSASSA-PKCS1-v1_5' },
  ES256: { name: 'ECDSA', hash: 'SHA-256' },
};

/**
 * Signs `claims` as a JWT with `key`, by the key's algorithm. The header
 * defaults to the key's `alg` and `kid`; a test that forges one may name
 * others, and the signature is still the key's.
 */
export async function signTestIdToken(
  key: SigningKey,
  claims: Readonly<Record<string, unknown>>,
  header: Readonly<Record<string, unknown>> = { alg: key.jwk.alg, kid: key.jwk.kid, typ: 'JWT' },
): Promise<string> {
  const data = `${segment(header)}.${segment(claims)}`;

  const signature = await crypto.subtle.sign(
    SIGN_AS[key.jwk.alg],
    key.privateKey,
    encoder.encode(data),
  );

  return `${data}.${encodeBase64urlNoPadding(new Uint8Array(signature))}`;
}

function checkUser(label: string, user: unknown): TestOidcUser {
  if (typeof user !== 'object' || user === null)
    throw new AuthConfigError(`${HELPER}: ${label} must be an object with a sub`);

  const { sub, email, emailVerified, claims } = user as Record<string, unknown>;

  if (typeof sub !== 'string' || sub.length === 0 || sub.length > 255)
    throw new AuthConfigError(`${HELPER}: ${label}.sub must be a string of 1 to 255 characters`);

  if (email !== undefined && email !== null && typeof email !== 'string')
    throw new AuthConfigError(`${HELPER}: ${label}.email must be a string or null`);

  if (emailVerified !== undefined && typeof emailVerified !== 'boolean')
    throw new AuthConfigError(`${HELPER}: ${label}.emailVerified must be a boolean`);

  if (claims !== undefined && (typeof claims !== 'object' || claims === null))
    throw new AuthConfigError(`${HELPER}: ${label}.claims must be an object`);

  for (const name of Object.keys(claims ?? {}))
    if (PROTOCOL_CLAIMS.includes(name))
      throw new AuthConfigError(`${HELPER}: ${label}.claims cannot set ${name}`);

  return user as TestOidcUser;
}

function checkOptions(options: TestOidcProviderOptions) {
  const issuer: unknown = options.issuer ?? 'https://oidc.test';
  const clientId: unknown = options.clientId ?? 'test-client';

  const clientSecret: unknown =
    options.clientSecret === undefined ? 'test-client-secret' : options.clientSecret;

  const seed: unknown = options.seed ?? 'noctcore-test-oidc';
  const algorithm: unknown = options.algorithm ?? 'RS256';

  if (typeof issuer !== 'string' || !URL.canParse(issuer) || new URL(issuer).protocol !== 'https:')
    throw new AuthConfigError(`${HELPER}: issuer must be an https URL`);

  if (typeof clientId !== 'string' || clientId.length === 0)
    throw new AuthConfigError(`${HELPER}: clientId must be a non-empty string`);

  if (clientSecret !== null && (typeof clientSecret !== 'string' || clientSecret.length === 0))
    throw new AuthConfigError(`${HELPER}: clientSecret must be a non-empty string or null`);

  if (typeof seed !== 'string' || seed.length === 0)
    throw new AuthConfigError(`${HELPER}: seed must be a non-empty string`);

  if (algorithm !== 'RS256' && algorithm !== 'ES256')
    throw new AuthConfigError(`${HELPER}: algorithm must be RS256 or ES256`);

  const signWith: TestOidcAlgorithm = algorithm;

  if (options.now !== undefined && typeof options.now !== 'function')
    throw new AuthConfigError(`${HELPER}: now must be a function`);

  return {
    issuer: issuer.replace(/\/+$/u, ''),
    clientId,
    clientSecret,
    seed,
    algorithm: signWith,
    user: checkUser(
      'user',
      options.user === undefined
        ? { sub: 'test-user', email: 'test-user@example.test' }
        : options.user,
    ),
    now: options.now ?? (() => systemClock.now()),
  };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

/** `application/x-www-form-urlencoded` of one value, as a client encodes Basic credentials (RFC 6749 section 2.3.1). */
const formEncode = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);

export function testOidcProvider(options: TestOidcProviderOptions = {}): TestOidcProvider {
  assertHelperRuns(HELPER);

  const settings = checkOptions(options);
  const { issuer, clientId, clientSecret, algorithm, now } = settings;
  const codeKey = sha256(encoder.encode(`code:${settings.seed}`));

  const endpoints = {
    discovery: `${issuer}/.well-known/openid-configuration`,
    jwks: `${issuer}/jwks`,
    authorize: `${issuer}/authorize`,
    token: `${issuer}/token`,
  };

  let user = settings.user;
  let key: Promise<SigningKey> | null = null;
  /** Codes this process redeemed, to when they expire: each is good once. */
  const spent = new Map<string, number>();

  const signingKey = () =>
    (key ??= algorithm === 'RS256' ? testOidcRsaKey() : testOidcKey(settings.seed));

  function sealCode(claims: CodeClaims): string {
    const payload = segment(claims);

    return `${payload}.${hmacSha256Base64url(codeKey, payload)}`;
  }

  function openCode(code: string): CodeClaims | null {
    const [payload = '', mac = '', extra] = code.split('.');

    if (extra !== undefined || !secretsEqual(mac, hmacSha256Base64url(codeKey, payload)))
      return null;

    const claims = JSON.parse(
      new TextDecoder().decode(decodeBase64urlIgnorePadding(payload)),
    ) as CodeClaims;

    return claims.expiresAt > now() ? claims : null;
  }

  /** The callback URL for an authorization request, with its code, or why the request is refused. */
  function authorize(url: URL, who: TestOidcUser): URL | string {
    const one = (name: string) => {
      const values = url.searchParams.getAll(name);

      return values.length === 1 ? (values[0] ?? null) : null;
    };

    const redirectUri = one('redirect_uri');

    if (`${url.origin}${url.pathname}` !== endpoints.authorize) return 'not this endpoint';
    if (one('response_type') !== 'code') return 'response_type must be code';
    if (one('client_id') !== clientId) return 'unknown client_id';
    if (redirectUri === null || !/^https?:$/u.test(URL.parse(redirectUri)?.protocol ?? ''))
      return 'redirect_uri must be an http or https URL';
    if (!(one('scope') ?? '').split(' ').includes('openid')) return 'scope must include openid';
    if (one('code_challenge_method') !== 'S256') return 'code_challenge_method must be S256';

    const challenge = one('code_challenge');

    if (challenge === null) return 'code_challenge is required';

    const code = sealCode({
      user: who,
      clientId,
      redirectUri,
      challenge,
      nonce: one('nonce'),
      expiresAt: now() + CODE_TTL_MS,
    });

    const callback = new URL(redirectUri);
    const state = one('state');

    callback.searchParams.set('code', code);

    if (state !== null) callback.searchParams.set('state', state);

    callback.searchParams.set('iss', issuer);

    return callback;
  }

  function clientRefused(request: Request, form: URLSearchParams): boolean {
    if (clientSecret === null) return form.get('client_id') !== clientId;

    const expected = `Basic ${btoa(`${formEncode(clientId)}:${formEncode(clientSecret)}`)}`;

    return !secretsEqual(request.headers.get('authorization') ?? '', expected);
  }

  async function token(request: Request): Promise<Response> {
    const form = new URLSearchParams(await request.text());

    if (form.get('grant_type') !== 'authorization_code')
      return json({ error: 'unsupported_grant_type' }, 400);

    if (clientRefused(request, form)) return json({ error: 'invalid_client' }, 401);

    const code = form.get('code') ?? '';
    const claims = openCode(code);
    const at = now();

    for (const [spentCode, expiresAt] of spent) if (expiresAt <= at) spent.delete(spentCode);

    if (!claims || spent.has(code)) return json({ error: 'invalid_grant' }, 400);

    spent.set(code, claims.expiresAt);

    if (
      claims.clientId !== clientId ||
      form.get('redirect_uri') !== claims.redirectUri ||
      codeChallenge(form.get('code_verifier') ?? '') !== claims.challenge
    )
      return json({ error: 'invalid_grant' }, 400);

    const iat = Math.floor(at / 1000);
    const { sub, email, emailVerified } = claims.user;

    const idToken = await signTestIdToken(await signingKey(), {
      ...claims.user.claims,
      iss: issuer,
      sub,
      aud: clientId,
      iat,
      exp: iat + ID_TOKEN_TTL_S,
      ...(claims.nonce === null ? {} : { nonce: claims.nonce }),
      ...(typeof email === 'string' ? { email, email_verified: emailVerified ?? true } : {}),
    });

    return json({
      access_token: generateToken(),
      token_type: 'Bearer',
      expires_in: 3600,
      id_token: idToken,
    });
  }

  async function jwks() {
    return { keys: [(await signingKey()).jwk] };
  }

  const discovery = {
    issuer,
    authorization_endpoint: endpoints.authorize,
    token_endpoint: endpoints.token,
    jwks_uri: endpoints.jwks,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [algorithm],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: [clientSecret === null ? 'none' : 'client_secret_basic'],
    scopes_supported: ['openid', 'email'],
    authorization_response_iss_parameter_supported: true,
  };

  /** What answers each method and URL; `/authorize` is `approve`. */
  const routes = new Map<string, (request: Request) => Promise<Response>>([
    [`GET ${endpoints.discovery}`, () => Promise.resolve(json(discovery))],
    [`GET ${endpoints.jwks}`, async () => json(await jwks())],
    [`POST ${endpoints.token}`, token],
  ]);

  async function handle(request: Request): Promise<Response> {
    assertHelperRuns(HELPER);

    const url = new URL(request.url);
    const route = routes.get(`${request.method} ${url.origin}${url.pathname}`);

    return route ? route(request) : json({ error: 'not_found' }, 404);
  }

  const fetch: typeof globalThis.fetch = (input, init) => handle(new Request(input, init));

  const http = createHttp({ fetch, timeoutMs: 5_000, maxResponseBytes: 64 * 1024 });
  const own = (context: ProviderContext): ProviderContext => ({ http, now: context.now });

  function provider(input: TestOidcProviderInput): OAuthProvider {
    assertHelperRuns(HELPER);

    const inner = oidc({
      id: input.id ?? 'test-oidc',
      issuer,
      clientId,
      clientSecret,
      redirectUri: input.redirectUri,
      ...(input.scopes === undefined ? {} : { scopes: input.scopes }),
      algorithms: [algorithm],
    });

    const wrapped: OAuthProvider = {
      id: inner.id,
      issuer,
      redirectUri: inner.redirectUri,
      authorizationUrl(request, context) {
        assertHelperRuns(HELPER);

        return inner.authorizationUrl(request, own(context));
      },
      exchange(request, context) {
        assertHelperRuns(HELPER);

        return inner.exchange(request, own(context));
      },
    };

    return markTestHelper(wrapped, HELPER);
  }

  return {
    issuer,
    clientId,
    clientSecret,
    handle,
    fetch,
    setUser(next) {
      user = checkUser('user', next);
    },
    approve(authorizationUrl, who) {
      assertHelperRuns(HELPER);

      const answer = authorize(
        new URL(authorizationUrl),
        who === undefined ? user : checkUser('user', who),
      );

      if (typeof answer === 'string') throw new Error(`${HELPER}: approve refused: ${answer}`);

      return answer;
    },
    provider,
    jwks,
  };
}
