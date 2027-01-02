// The adapter wired the way the docs say, over the core's in-memory stores,
// and a browser-like client that keeps cookies and sends Origin and
// Sec-Fetch-Site like a page would: through a Route Handler (a real
// `Request` and `Response`), a Server Action or a Server Component (the
// request `next/headers` sees, from `next-request.ts`).
import {
  createAuth,
  type AuthConfig,
  type AuthUser,
  type IssuedSession,
  type SessionCookieConfig,
} from '@noctcore/auth';
import { apiKeys } from '@noctcore/auth/api-keys';
import {
  manualClock,
  MemoryApiKeyStore,
  memoryStores,
  plainHasher,
  recordingMailer,
} from '@noctcore/auth/testing';
import { createNextAuth, type NextAuthOptions } from '../src';
import { onRequest, written } from './next-request';

export const ORIGIN = 'http://app.test';
export const EMAIL = 'ada@example.com';
export const PASSWORD = 'correct horse battery staple';
export const CSRF_SECRET = 'csrf-secret-that-is-at-least-32-bytes-long';
export const AUTH_SECRET = 'auth-secret-that-is-at-least-32-bytes-long';
export const META = { ip: '192.0.2.1', userAgent: 'test' };

type Hooks = AuthConfig<AuthUser, Record<string, never>, []>['hooks'];

/** `hooks` adds app hooks to the core (none by default). */
export function makeAuth(cookie: SessionCookieConfig = { secure: false }, hooks?: Hooks) {
  const clock = manualClock();
  const stores = memoryStores(clock);
  const mailer = recordingMailer();

  const auth = createAuth({
    allowTestHelpers: true,
    stores,
    clock,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie },
    secret: AUTH_SECRET,
    urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
    mailer,
    ...(hooks ? { hooks } : {}),
  });

  return { auth, clock, stores, mailer };
}

export type TestAuth = ReturnType<typeof makeAuth>['auth'];

/** The users' roles, changed by a test to see a role change land on the next request. */
export const roles = new Map<string, readonly string[]>();

export function setup(
  overrides: Partial<NextAuthOptions> = {},
  cookie: SessionCookieConfig = { secure: false },
  hooks?: Hooks,
) {
  const made = makeAuth(cookie, hooks);

  const next = createNextAuth({
    auth: made.auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    roles: (user: AuthUser) => roles.get(user.id) ?? [],
    ...overrides,
  });

  return { ...made, next };
}

/** Registers and signs a user in through the core. */
export async function issue(
  auth: TestAuth,
  email = EMAIL,
): Promise<IssuedSession<Record<string, never>>> {
  await auth.register({ email, password: PASSWORD, meta: META });

  const login = await auth.login({ email, password: PASSWORD, meta: META });

  if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

  return login.value.session;
}

/** Splits `Set-Cookie` lines into `[name, value, maxAge]`. */
function parseSetCookie(line: string): [string, string, number | undefined] {
  const [pair = '', ...attributes] = line.split(';');
  const eq = pair.indexOf('=');
  const maxAge = attributes.map((a) => a.trim()).find((a) => a.startsWith('Max-Age='));

  return [
    pair.slice(0, eq),
    decodeURIComponent(pair.slice(eq + 1)),
    maxAge === undefined ? undefined : Number(maxAge.slice('Max-Age='.length)),
  ];
}

/** Request headers a browser adds, overridable per call; null drops one. */
export type HeaderOverrides = Record<string, string | null>;

export class Browser {
  readonly cookies = new Map<string, string>();

  constructor(readonly origin = ORIGIN) {}

  cookieHeader(): string {
    return [...this.cookies]
      .map(([name, value]) => `${name}=${encodeURIComponent(value)}`)
      .join('; ');
  }

  absorb(lines: readonly string[]): void {
    for (const line of lines) {
      const [name, value, maxAge] = parseSetCookie(line);

      if (maxAge === 0) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  /** The value of a cookie whose name ends with `suffix` (`csrf` matches `__Host-csrf`). */
  cookie(suffix: string): string | undefined {
    for (const [name, value] of this.cookies)
      if (name === suffix || name === `__Host-${suffix}`) return value;

    return undefined;
  }

  headers(method: string, overrides: HeaderOverrides = {}): Record<string, string> {
    const base: Record<string, string> = { 'user-agent': 'test' };
    const cookie = this.cookieHeader();

    if (cookie !== '') base['cookie'] = cookie;

    if (method !== 'GET' && method !== 'HEAD') {
      base['origin'] = this.origin;
      base['sec-fetch-site'] = 'same-origin';
    }

    for (const [name, value] of Object.entries(overrides)) {
      if (value === null) delete base[name];
      else base[name] = value;
    }

    return base;
  }

  /** Calls a Route Handler with a real `Request`, keeping the cookies it sets. */
  async fetch(
    handler: (request: Request, segment: undefined) => Promise<Response>,
    method = 'GET',
    overrides: HeaderOverrides = {},
    body?: string,
  ): Promise<Response> {
    const init: RequestInit = { method, headers: this.headers(method, overrides) };

    if (body !== undefined) init.body = body;

    const response = await handler(new Request(`${ORIGIN}/api/test`, init), undefined);

    this.absorb(response.headers.getSetCookie());

    return response;
  }

  /** Calls a Server Action as Next.js does (a POST), keeping the cookies it writes. */
  async act<A extends readonly unknown[], R>(
    action: (...args: A) => Promise<R>,
    args: A,
    overrides: HeaderOverrides = {},
  ): Promise<R> {
    onRequest(this.headers('POST', overrides));

    const result = await action(...args);

    this.absorb(written());

    return result;
  }

  /** Renders as a Server Component would: the request `next/headers` sees for a page load. */
  async render<R>(fn: () => Promise<R>, overrides: HeaderOverrides = {}): Promise<R> {
    onRequest(this.headers('GET', overrides));

    return fn();
  }

  /** A form as a page renders it, with the CSRF cookie's token in the hidden field. */
  form(fields: Record<string, string> = {}, fieldName = 'csrf_token'): FormData {
    const form = new FormData();
    const token = this.cookie('csrf');

    if (token !== undefined) form.set(fieldName, token);

    for (const [name, value] of Object.entries(fields)) form.set(name, value);

    return form;
  }

  /**
   * Puts a signed-in session in the jar, as a sign-in response would: the
   * session cookie, and the trusted-device cookie when the sign-in set one.
   */
  hold(
    issued: Pick<IssuedSession<unknown>, 'cookie'> &
      Partial<Pick<IssuedSession<unknown>, 'deviceCookie'>>,
  ): void {
    this.cookies.set(issued.cookie.name, issued.cookie.value);

    const device = issued.deviceCookie;

    if (device !== undefined && device.value !== '' && device.attributes.maxAge !== 0)
      this.cookies.set(device.name, device.value);
  }
}

/** The scopes the API key plugin of `keySetup` allows, and what each role may hold. */
export const KEY_SCOPES = ['repo:read', 'repo:write'] as const;

/**
 * The adapter over an auth with the API keys plugin (prefix `acme`). Every
 * user may hold both scopes until a test narrows `keyRights`, which
 * `permits` reads on every request.
 */
export function keySetup(overrides: Partial<NextAuthOptions> = {}) {
  const clock = manualClock();
  const stores = memoryStores(clock);
  const keyRights = new Map<string, readonly string[]>();

  const auth = createAuth({
    allowTestHelpers: true,
    stores,
    clock,
    password: { hasher: plainHasher(), breachCheck: false },
    session: { cookie: { secure: false } },
    secret: AUTH_SECRET,
    urls: { resetPassword: (token) => `${ORIGIN}/reset#${token}` },
    mailer: recordingMailer(),
    plugins: [
      apiKeys({
        store: new MemoryApiKeyStore(),
        prefix: 'acme',
        scopes: KEY_SCOPES,
        permits: ({ user, scope }) => (keyRights.get(user.id) ?? KEY_SCOPES).includes(scope),
        isActive: 'no-disabled-accounts',
      }),
    ],
  });

  const next = createNextAuth({
    auth,
    trustedHops: 0,
    csrf: { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN] },
    ...overrides,
  });

  /** Signs `email` in and creates a key with `scopes`: the session and the whole key. */
  async function keyFor(
    email = EMAIL,
    scopes: readonly string[] = ['repo:read'],
    expiresIn: '1h' | '90d' = '90d',
  ) {
    await auth.register({ email, password: PASSWORD, meta: META });

    const login = await auth.login({ email, password: PASSWORD, meta: META });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const issued = login.value.session;

    const created = await auth.apiKeys.create({
      session: issued.session,
      name: 'cli',
      scopes: [...scopes],
      expiresIn,
      meta: META,
    });

    if (!created.ok) throw new Error(`key creation failed: ${created.code}`);

    return { issued, token: created.value.token, keyId: created.value.key.id };
  }

  return { auth, clock, stores, next, keyRights, keyFor };
}
