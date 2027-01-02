// A244: the test helpers loaded in a production process.
//
// `@noctcore/auth/testing` holds what must never serve real users: memory
// stores that forget everything on a restart, fakes, and the helpers an
// end-to-end suite signs in with (`testSession` mints a session for any user
// id, `testCaptcha` passes a fixed token, `testOidcProvider` signs in whoever
// it is told with a key anyone can derive). An import left in a server file,
// a test setup bundled into the production build, or a second copy of the
// package that never saw the import would hand those to an attacker. So the
// entry point, each store, fake and helper records on `globalThis` that it is
// loaded, under a `Symbol.for` key every copy of the package shares, as a
// property nothing can remove or rewrite, and `createAuth` refuses to start
// with the record there under `NODE_ENV` production (any case, any
// whitespace), refuses `allowTestHelpers: true` under production, refuses a
// config that holds a helper, and outside production refuses the record or a
// helper without `allowTestHelpers: true`, so a production process that never
// sets `NODE_ENV` refuses too. Each helper checks again when it runs.
//
// Stopped by: shared/test-helpers.ts (`markTestHelpersLoaded` writes the
//   record, non-configurable and non-writable, and throws when `globalThis`
//   refuses it; `assertTestHelpers`, the first step of `createAuth`;
//   `assertHelperRuns` and `assertAuthAllowsHelpers`, the helpers' own check),
//   shared/node-env.ts (`isProductionEnv`: trimmed, any letter case),
//   testing/index.ts and testing/memory/in-memory.ts and testing/fakes.ts (the
//   entry point and every store and fake record it, so a bundler that drops
//   the entry's top-level code still leaves the record),
//   create-auth.ts (the check runs before anything else is built).
//   scripts/check-consumer.ts runs the same attack on the packed package: an
//   ES module and a CommonJS copy side by side, and a bundle that imports only
//   a memory store.
// Learn: Design choices (/auth/learn/design-choices/)
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAuth } from '../../src';
import { testCaptcha, testSession, testUser } from '../../src/testing-entry';
import {
  assertTestHelpers,
  TEST_HELPERS_LOADED,
  testHelpersLoaded,
} from '../../src/shared/test-helpers';
import { setup } from './support';

afterEach(() => {
  vi.unstubAllEnvs();
});

const PRODUCTION_SPELLINGS = ['production', 'Production', ' PRODUCTION ', 'production\n'];

describe('A244: the test helpers loaded in a production process', () => {
  it('createAuth refuses to start with the testing entry point loaded, under NODE_ENV production in any spelling', () => {
    expect(testHelpersLoaded()).toBe(true);

    for (const spelling of PRODUCTION_SPELLINGS) {
      vi.stubEnv('NODE_ENV', spelling);

      for (const allowTestHelpers of [undefined, false, true])
        expect(() => setup(allowTestHelpers === undefined ? {} : { allowTestHelpers })).toThrow(
          /createAuth refused to start: @noctcore\/auth\/testing is loaded in this process and NODE_ENV is production/u,
        );
    }
  });

  it('createAuth refuses the loaded entry point without allowTestHelpers, so a process that never sets NODE_ENV refuses too', () => {
    vi.stubEnv('NODE_ENV', '');

    expect(() => setup({ allowTestHelpers: false })).toThrow(
      /@noctcore\/auth\/testing is loaded in this process. Pass allowTestHelpers: true/u,
    );

    vi.stubEnv('NODE_ENV', 'test');

    expect(() => setup({ allowTestHelpers: undefined as never })).toThrow(
      /Pass allowTestHelpers: true/u,
    );
  });

  it('refuses allowTestHelpers: true under production, and a config holding a helper, even where no record was written', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() => assertTestHelpers({ allowTestHelpers: true }, false)).toThrow(
      /allowTestHelpers is true and NODE_ENV is production/u,
    );

    vi.stubEnv('NODE_ENV', 'test');

    const captcha = testCaptcha();

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => assertTestHelpers({ captcha }, false)).toThrow(
      /the config holds testCaptcha from @noctcore\/auth\/testing and NODE_ENV is production/u,
    );

    vi.stubEnv('NODE_ENV', 'test');

    expect(() => assertTestHelpers({ captcha }, false)).toThrow(
      /the config holds testCaptcha from @noctcore\/auth\/testing. Pass allowTestHelpers: true/u,
    );

    expect(() => assertTestHelpers({ allowTestHelpers: 'true' }, false)).toThrow(
      /allowTestHelpers must be true or false/u,
    );
  });

  it('keeps the record: it cannot be deleted, rewritten or redefined', () => {
    const host = globalThis as Record<symbol, unknown>;

    // An ES module is strict code: a delete of a non-configurable property throws.
    expect(() => delete host[TEST_HELPERS_LOADED]).toThrow(TypeError);

    expect(Reflect.deleteProperty(host, TEST_HELPERS_LOADED)).toBe(false);

    expect(() => {
      host[TEST_HELPERS_LOADED] = false;
    }).toThrow(TypeError);

    expect(() => Object.defineProperty(host, TEST_HELPERS_LOADED, { value: false })).toThrow(
      TypeError,
    );

    expect(Reflect.set(host, TEST_HELPERS_LOADED, undefined)).toBe(false);
    expect(testHelpersLoaded()).toBe(true);

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => setup()).toThrow(/createAuth refused to start/u);
  });

  it('a second copy of the package, loaded after the first, sees the record and refuses too', async () => {
    vi.resetModules();

    // Fresh module instances: every module of the package again, as a second
    // installed copy (or a CommonJS build next to the ES one) would load them.
    const copy = await import('../../src');
    const copyGuard = await import('../../src/shared/test-helpers');

    expect(copy.createAuth).not.toBe(createAuth);
    expect(copyGuard.testHelpersLoaded()).toBe(true);

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => copyGuard.assertTestHelpers({})).toThrow(
      /createAuth refused to start: @noctcore\/auth\/testing is loaded/u,
    );

    expect(() => copy.createAuth({} as never)).toThrow(
      /createAuth refused to start: @noctcore\/auth\/testing is loaded/u,
    );
  });

  it('the helpers refuse an auth made without the flag, and a copy of one made with it', async () => {
    const { auth } = setup();
    const copied = { ...auth };

    await expect(testSession({ auth: copied, userId: 'user_1' })).rejects.toThrow(
      /testSession needs the auth your tests made with allowTestHelpers: true/u,
    );

    await expect(testUser({ auth: copied, email: 'ada@example.com' })).rejects.toThrow(
      /testUser needs the auth your tests made with allowTestHelpers: true/u,
    );
  });

  it('the helpers refuse to run once NODE_ENV says production, with an auth made before', async () => {
    const { auth } = setup();

    vi.stubEnv('NODE_ENV', ' Production ');

    await expect(testSession({ auth, userId: 'user_1' })).rejects.toThrow(
      /testSession refused to run: NODE_ENV is production/u,
    );

    await expect(testUser({ auth, email: 'ada@example.com' })).rejects.toThrow(
      /testUser refused to run: NODE_ENV is production/u,
    );

    expect(() => testCaptcha()).toThrow(/testCaptcha refused to run: NODE_ENV is production/u);
    expect(() => createAuth({} as never)).toThrow(/createAuth refused to start/u);
  });
});
