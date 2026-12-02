// The shared CSRF table (packages/auth/tests/adapters/csrf-cases.ts), run
// through CsrfMiddleware and through csrfGate (built from a real module's
// options). auth-trpc runs the same rows through its context, so neither the
// two adapters nor the two Nest entry points can give different answers for
// the same cookies.
import { Test } from '@nestjs/testing';
import { isSafeMethod } from '@noctcore/auth';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  buildRequest,
  casesFor,
  expectedOutcome,
  outcome,
  PARITY_CONFIGS,
  type Observed,
  type ParityConfig,
  type ParitySession,
} from '../../auth/tests/adapters/csrf-cases';
import { AuthModule, csrfGate } from '../src';
import { CsrfMiddleware } from '../src/csrf.middleware';
import { resolveOptions } from '../src/options';
import { handedCsrfToken, type RawResponse } from '../src/request';
import { makeAuth } from './support';

class Response implements RawResponse {
  statusCode = 200;
  readonly headers = new Map<string, number | string | readonly string[]>();

  getHeader(name: string) {
    return this.headers.get(name) as number | string | string[] | undefined;
  }

  setHeader(name: string, value: number | string | readonly string[]) {
    this.headers.set(name, value);
  }

  end() {}
}

type Entry = (req: object, res: Response, next: () => void) => Promise<void>;

const { auth } = makeAuth();

const entries: Record<string, (config: ParityConfig) => Promise<Entry>> = {
  CsrfMiddleware: async (config) => {
    const middleware = new CsrfMiddleware(
      resolveOptions({ auth, trustedHops: 0, csrf: PARITY_CONFIGS[config] }),
    );

    return (req, res, next) => middleware.use(req, res, next);
  },
  csrfGate: async (config) => {
    const moduleRef = await Test.createTestingModule({
      imports: [AuthModule.forRoot({ auth, trustedHops: 0, csrf: PARITY_CONFIGS[config] })],
    }).compile();

    return csrfGate(moduleRef);
  },
};

describe.each(Object.entries(entries))('the CSRF table, through %s', (name, build) => {
  const built = new Map<ParityConfig, Promise<Entry>>();

  const entry = (config: ParityConfig): Promise<Entry> => {
    const cached = built.get(config) ?? build(config);

    built.set(config, cached);

    return cached;
  };

  let session: ParitySession;

  beforeAll(async () => {
    const credentials = { email: `${name}@example.com`, password: 'correct horse battery' };

    await auth.register({ ...credentials, meta: { ip: '192.0.2.1' } });

    const login = await auth.login({ ...credentials, meta: { ip: '192.0.2.1' } });

    if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

    const issued = login.value.session;

    session = { id: issued.session.id, cookie: `${auth.cookieName}=${issued.token}` };
  });

  it.each(casesFor('nestjs').map((row) => [row.name, row] as const))('%s', async (_name, row) => {
    const request = buildRequest(row, session);
    const req = { method: request.method, url: '/api/x', headers: { ...request.headers } };
    const res = new Response();
    let passed = false;

    await (
      await entry(request.config)
    )(req, res, () => {
      passed = true;
    });

    const setCookies = ((res.getHeader('set-cookie') ?? []) as string[]).map(
      (line) => line.split('=')[0] as string,
    );

    const seen: Observed = !isSafeMethod(row.method)
      ? { allowed: passed && res.statusCode === 200 }
      : { setCookies, token: handedCsrfToken(req) ?? '' };

    expect(outcome(request, seen)).toEqual(expectedOutcome(row));
  });
});
