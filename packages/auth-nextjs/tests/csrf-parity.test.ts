// The shared CSRF table (packages/auth/tests/adapters/csrf-cases.ts), run
// through a Route Handler wrapped by `route()` (every row) and a Server
// Action wrapped by `action()` (the POST rows, with the token in the form
// field instead of the header). auth-nestjs and auth-trpc run the same rows,
// so the adapters cannot give different answers for the same cookies.
//
// The last block runs every row through an API key route instead: whatever
// the cookies, origin and token say, it answers on the key alone.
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
import { createNextAuth } from '../src';
import { onRequest, written } from './next-request';
import { keySetup, makeAuth } from './support';

const { auth } = makeAuth();

const adapterFor = (config: ParityConfig) =>
  createNextAuth({ auth, trustedHops: 0, csrf: PARITY_CONFIGS[config] });

let session: ParitySession;

beforeAll(async () => {
  const credentials = { email: 'parity@example.com', password: 'correct horse battery' };

  await auth.register({ ...credentials, meta: { ip: '192.0.2.1' } });

  const login = await auth.login({ ...credentials, meta: { ip: '192.0.2.1' } });

  if (!login.ok || login.value.kind !== 'session') throw new Error('sign-in failed');

  const issued = login.value.session;

  session = { id: issued.session.id, cookie: `${auth.cookieName}=${issued.token}` };
});

const names = (lines: readonly string[]) =>
  lines.map((line) => line.split('=')[0] as string).filter((name) => name !== auth.cookieName);

describe('the CSRF table, through route()', () => {
  it.each(casesFor('nextjs').map((row) => [row.name, row] as const))('%s', async (_name, row) => {
    const request = buildRequest(row, session);

    const route = adapterFor(request.config).route(() => new Response('ran'), {
      session: 'optional',
    });

    const response = await route(
      new Request('http://app.test/api', { method: request.method, headers: request.headers }),
      undefined,
    );

    const lines = response.headers.getSetCookie();
    const handed = lines.find((line) => line.startsWith('csrf='));

    const seen: Observed = isSafeMethod(row.method)
      ? {
          setCookies: names(lines),
          token:
            handed === undefined ? (request.cookieToken ?? '') : (handed.split(/[=;]/u)[1] ?? ''),
        }
      : { allowed: response.status === 200 };

    expect(outcome(request, seen)).toEqual(expectedOutcome(row));
  });
});

describe('the CSRF table, through action()', () => {
  const rows = casesFor('nextjs').filter((row) => row.method === 'POST');

  it.each(rows.map((row) => [row.name, row] as const))('%s', async (_name, row) => {
    const request = buildRequest(row, session);
    const adapter = adapterFor(request.config);
    const action = adapter.action(async (_ctx, _form: FormData) => 'ran', { session: 'optional' });
    const { [adapter.csrfHeaderName]: headerToken, ...headers } = request.headers;
    const form = new FormData();

    if (headerToken !== undefined) form.set(adapter.csrfFieldName, headerToken);

    onRequest(headers);

    const result = await action(form);

    expect(names(written())).toEqual([]);
    expect(outcome(request, { allowed: result === 'ran' })).toEqual(expectedOutcome(row));
  });
});

describe('the CSRF table, through an API key route', () => {
  const keyed = keySetup();
  let paritySession: ParitySession;
  let token: string;

  beforeAll(async () => {
    const made = await keyed.keyFor('parity-key@example.com');

    token = made.token;

    paritySession = {
      id: made.issued.session.id,
      cookie: `${keyed.auth.cookieName}=${made.issued.token}`,
    };
  });

  it.each(casesFor('nextjs').map((row) => [row.name, row] as const))(
    '%s: refused without the key and served with it, setting no cookie',
    async (_name, row) => {
      const request = buildRequest(row, paritySession);

      const route = createNextAuth({
        auth: keyed.auth,
        trustedHops: 0,
        csrf: PARITY_CONFIGS[request.config],
      }).route(() => new Response('ran'), { apiKey: { scope: 'repo:read' } });

      const send = (headers: Record<string, string>) =>
        route(new Request('http://app.test/api', { method: request.method, headers }), undefined);

      const refused = await send(request.headers);

      expect(refused.status).toBe(401);
      expect(await refused.json()).toEqual({ error: { code: 'invalid_token' } });
      expect(refused.headers.getSetCookie()).toEqual([]);

      const served = await send({ ...request.headers, authorization: `Bearer ${token}` });

      expect(served.status).toBe(200);
      expect(served.headers.getSetCookie()).toEqual([]);
    },
  );
});
