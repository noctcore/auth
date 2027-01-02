// The app's router over in-memory stores, and a small browser stand-in that
// keeps cookies and echoes the CSRF token, so the unit tests need no
// database. tests/postgres.int.test.ts runs the same calls on Prisma.
import {
  type ManualClock,
  manualClock,
  memoryStores,
  MemoryTwoFactorStore,
  plainHasher,
  recordingMailer,
} from '@noctcore/auth/testing';
import { buildAuth, type AuthStores } from '../src/server/auth';
import { createTrpcHandler, type TrpcHandler } from '../src/server/trpc-handler';

export const ORIGIN = 'http://localhost:3200';
export const PASSWORD = 'correct horse battery staple';

export const SETTINGS = {
  authSecret: 'test-auth-secret-that-is-32-bytes-or-more',
  csrfSecret: 'test-csrf-secret-that-is-32-bytes-or-more',
  // 32 distinct bytes: aesGcmCipher refuses a key of one repeated byte.
  totpKey: new Uint8Array(Array.from({ length: 32 }, (_, i) => (i * 73 + 19) % 256)),
  origin: ORIGIN,
  secureCookies: false,
  trustedHops: 0,
  freshAuthAge: '10m',
} as const;

export interface TestAppOptions {
  readonly emailVerification?: 'code' | 'link';
  readonly stores?: AuthStores;
  readonly clock?: ManualClock;
}

/** The router and the auth behind it, with a mailer that records and a clock the test moves. */
export function testApp(options: TestAppOptions = {}) {
  const clock = options.clock ?? manualClock(1_800_000_000_000);
  const mailer = recordingMailer();
  const emailVerification = options.emailVerification ?? 'link';

  const stores = options.stores ?? {
    ...memoryStores(clock),
    twoFactor: new MemoryTwoFactorStore(),
  };

  const auth = buildAuth({
    stores,
    config: { ...SETTINGS, emailVerification },
    mailer,
    hasher: plainHasher(),
    clock,
    allowTestHelpers: true,
  });

  const handle = createTrpcHandler(auth, { ...SETTINGS, emailVerification });

  return { auth, handle, mailer, clock };
}

export interface Answer {
  readonly status: number;
  readonly data: unknown;
  /** The public code of a refusal, or undefined on success. */
  readonly code: string | undefined;
  readonly response: Response;
}

/** One browser: its own cookies and client IP, the page's origin unless told otherwise. */
export class TestBrowser {
  private readonly jar = new Map<string, string>();

  constructor(
    private readonly handle: TrpcHandler,
    private readonly ip = '127.0.0.1',
  ) {}

  cookie(name: string): string | undefined {
    return this.jar.get(name);
  }

  async send(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    const cookies = [...this.jar].map(([name, value]) => `${name}=${value}`).join('; ');

    if (cookies !== '') headers.set('cookie', cookies);

    const response = await this.handle(
      new Request(`${ORIGIN}${path}`, { ...init, headers }),
      this.ip,
    );

    for (const line of response.headers.getSetCookie()) {
      const [pair = ''] = line.split(';');
      const at = pair.indexOf('=');
      const name = pair.slice(0, at);
      const value = pair.slice(at + 1);

      if (value === '' || /max-age=0\b/iu.test(line)) this.jar.delete(name);
      else this.jar.set(name, value);
    }

    return response;
  }

  private static async answer(response: Response): Promise<Answer> {
    const body = (await response.json()) as {
      result?: { data?: unknown };
      error?: { data?: { auth?: { code?: string } | null }; message?: string };
    };

    return {
      status: response.status,
      data: body.result?.data,
      code:
        body.error === undefined ? undefined : (body.error.data?.auth?.code ?? body.error.message),
      response,
    };
  }

  async query(name: string, input?: unknown): Promise<Answer> {
    const search = input === undefined ? '' : `?input=${encodeURIComponent(JSON.stringify(input))}`;

    return TestBrowser.answer(await this.send(`/trpc/${name}${search}`));
  }

  /** A mutation as the page sends it: JSON, the page's Origin, the CSRF cookie echoed. */
  async mutate(
    name: string,
    input?: unknown,
    options: { csrf?: boolean; origin?: string } = {},
  ): Promise<Answer> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      origin: options.origin ?? ORIGIN,
    };

    if (options.csrf !== false) headers['x-csrf-token'] = this.jar.get('csrf') ?? '';

    return TestBrowser.answer(
      await this.send(`/trpc/${name}`, {
        method: 'POST',
        headers,
        body: input === undefined ? null : JSON.stringify(input),
      }),
    );
  }

  /** Loads the page (the session query hands out the CSRF cookie), registers and signs in. */
  async signUp(email: string, password = PASSWORD): Promise<void> {
    await this.query('session');
    await this.mutate('register', { email, password });
    await this.signIn(email, password);
  }

  async signIn(email: string, password = PASSWORD): Promise<Answer> {
    await this.query('session');

    return this.mutate('login', { email, password });
  }
}
