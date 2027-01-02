// The production check at boot: the NestJS module runs the core's
// `checkProduction` over the auth and its own trustedHops and CSRF settings
// when NODE_ENV is production. Left out, the option logs the findings and
// boots; `true` or an accept list refuses a production start on an
// error-level finding not accepted by id; `false` skips it. The test auth
// runs on the in-memory stores, the recording mailer and the plain hasher,
// which the check reports. It is made before NODE_ENV is set to production:
// made after, createAuth refuses it, as the testing entry point is loaded.
import { AuthConfigError, type ProductionCheckId } from '@noctcore/auth';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { resolveOptions, type AuthModuleOptions } from '../src/options';
import { CSRF_SECRET, makeAuth, ORIGIN, type TestAuth } from './support';

const AUTH_SECRET = 'auth-secret-that-is-at-least-32-bytes-long';

/** Every error-level finding the test auth has, so accepting them all boots it. */
const TEST_AUTH_ERRORS: readonly ProductionCheckId[] = [
  'cookie-secure',
  'user-store',
  'session-store',
  'token-store',
  'throttle-store',
  'password-hasher',
  'mailer',
];

interface Boot {
  readonly productionCheck?: AuthModuleOptions['productionCheck'];
  /** The CSRF secrets' first entry and the allowed origins. */
  readonly csrf?: readonly [string, readonly string[]];
}

/** Resolves the module's options as `AuthModule.forRoot` does at boot. */
function boot(auth: TestAuth, { productionCheck, csrf = [CSRF_SECRET, [ORIGIN]] }: Boot) {
  return resolveOptions({
    auth,
    trustedHops: 0,
    csrf: { secrets: [csrf[0]], allowedOrigins: csrf[1] },
    ...(productionCheck === undefined ? {} : { productionCheck }),
  });
}

describe('the production check at boot', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('runs nothing outside production', () => {
    vi.stubEnv('NODE_ENV', 'test');

    const { auth } = makeAuth();
    const error = vi.spyOn(auth.context.logger, 'error');

    expect(() => boot(auth, { productionCheck: true })).not.toThrow();
    expect(error).not.toHaveBeenCalled();
  });

  it('logs the findings in production by default, and boots', () => {
    const { auth } = makeAuth();

    vi.stubEnv('NODE_ENV', 'production');
    const error = vi.spyOn(auth.context.logger, 'error');

    expect(() => boot(auth, {})).not.toThrow();

    expect(error).toHaveBeenCalledWith(
      expect.stringMatching(/^Production check session-store: /u),
      expect.objectContaining({ check: 'session-store', severity: 'error' }),
    );
  });

  it('refuses a production start with true, naming each finding', () => {
    const { auth } = makeAuth();

    vi.stubEnv('NODE_ENV', 'production');
    const start = () => boot(auth, { productionCheck: true });

    expect(start).toThrow(AuthConfigError);
    expect(start).toThrow(/- session-store: /u);
    expect(start).toThrow(/- mailer: /u);
  });

  it('boots in production when every error-level finding is accepted by id', () => {
    const { auth } = makeAuth();

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => boot(auth, { productionCheck: { accept: TEST_AUTH_ERRORS } })).not.toThrow();
  });

  it('passes its own CSRF settings to the check', () => {
    const { auth } = makeAuth();
    const accept = { productionCheck: { accept: TEST_AUTH_ERRORS } };

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => boot(auth, { ...accept, csrf: [AUTH_SECRET, ['https://app.example']] })).toThrow(
      /- secret-distinct: /u,
    );

    expect(() => boot(auth, { ...accept, csrf: [CSRF_SECRET, ['http://localhost:3000']] })).toThrow(
      /- csrf-origins: /u,
    );
  });

  it('skips the check with false, and refuses a setting it cannot read anywhere', () => {
    const { auth } = makeAuth();

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => boot(auth, { productionCheck: false })).not.toThrow();

    vi.stubEnv('NODE_ENV', 'test');
    expect(() => boot(auth, { productionCheck: 'yes' as never })).toThrow(AuthConfigError);

    expect(() => boot(auth, { productionCheck: { accept: ['mailers' as never] } })).toThrow(
      /names no check: mailers/u,
    );
  });
});
