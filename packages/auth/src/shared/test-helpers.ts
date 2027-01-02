/**
 * The guard that keeps `@noctcore/auth/testing` out of production.
 *
 * The testing entry point holds what must never serve real users: memory
 * stores, fakes, and the helpers an app's end-to-end suite signs in with
 * (`testSession` mints a session for any user id, `testCaptcha` passes a
 * fixed token, `testOidcProvider` signs whatever identity it is told). Three
 * locks keep them out:
 *
 * - Loading the entry point records it on `globalThis`, under a
 *   `Symbol.for` key: the same key in every copy of the package (an ESM and
 *   a CommonJS build side by side, two installed versions), as a property
 *   that cannot be removed or rewritten. Each memory store, fake and helper
 *   records it again when it is made or called, so a bundler that drops the
 *   entry module's own top-level code (`sideEffects: false`) and imports a
 *   store straight from its chunk still leaves the record.
 * - `createAuth` refuses to start when the record is there and `NODE_ENV`
 *   says production (any letter case, any surrounding whitespace), when
 *   `allowTestHelpers: true` is set in production, when the config holds a
 *   helper (the test captcha, a plugin with the test identity provider), and,
 *   outside production, whenever the record or a helper is there without
 *   `allowTestHelpers: true`. So a production process that never sets
 *   `NODE_ENV` still refuses: its config has no reason to carry the flag.
 * - Every helper checks again when it runs: `NODE_ENV` production refuses
 *   it, and a helper that takes an auth refuses one made without the flag
 *   (made before the entry point was loaded, say).
 *
 * Guide: Build, "Testing your app"; Learn, "Design choices".
 */
import { assertBoolean } from './config-checks';
import { AuthConfigError } from './errors';
import { isProductionEnv } from './node-env';

/** On `globalThis` once the testing entry point is loaded, by any copy of the package. */
export const TEST_HELPERS_LOADED: unique symbol = Symbol.for('@noctcore/auth.testHelpersLoaded');

/**
 * The property a helper that changes what a config accepts carries (the test
 * captcha, the test identity provider and a plugin holding it); its value
 * names the helper. Enumerable, so an object spread keeps it.
 */
export const TEST_HELPER: unique symbol = Symbol.for('@noctcore/auth.testHelper');

/** The property a `createAuth` result made with `allowTestHelpers: true` carries. */
export const TEST_HELPERS_ALLOWED: unique symbol = Symbol.for('@noctcore/auth.testHelpersAllowed');

const ENTRY = '@noctcore/auth/testing';

type SymbolKeyed = Record<symbol, unknown>;

/**
 * Whether the testing entry point (or one of its stores, fakes or helpers)
 * was loaded in this process. `host` is `globalThis` but in the tests.
 */
export function testHelpersLoaded(host: object = globalThis): boolean {
  return (host as SymbolKeyed)[TEST_HELPERS_LOADED] === true;
}

/**
 * Records that the testing entry point is loaded. The record cannot be
 * deleted or overwritten. Where `globalThis` refuses it (frozen), this
 * throws: a record that could not be written would let `createAuth` start
 * in production with the helpers loaded.
 */
export function markTestHelpersLoaded(host: object = globalThis): void {
  if (testHelpersLoaded(host)) return;

  try {
    Object.defineProperty(host, TEST_HELPERS_LOADED, {
      value: true,
      enumerable: false,
      writable: false,
      configurable: false,
    });
  } catch {
    // Read below: a refused write leaves no record.
  }

  if (!testHelpersLoaded(host))
    throw new AuthConfigError(
      `${ENTRY} could not record that it is loaded (globalThis refused the property), so createAuth could not refuse it in production`,
    );
}

/** Marks `value` as the test helper `name` and returns it. */
export function markTestHelper<T extends object>(value: T, name: string): T {
  Object.defineProperty(value, TEST_HELPER, { value: name, enumerable: true });

  return value;
}

/** The helper `value` is, or undefined for anything else (a read that throws included). */
export function testHelperName(value: unknown): string | undefined {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null)
    return undefined;

  try {
    const name: unknown = (value as SymbolKeyed)[TEST_HELPER];

    return typeof name === 'string' ? name : undefined;
  } catch {
    return undefined;
  }
}

/** The test helpers a config holds: its captcha, and each plugin that carries one. */
function helpersIn(config: { readonly captcha?: unknown; readonly plugins?: unknown }): string[] {
  const plugins: readonly unknown[] = Array.isArray(config.plugins) ? config.plugins : [];

  return [config.captcha, ...plugins]
    .map((value) => testHelperName(value))
    .filter((name): name is string => name !== undefined);
}

/**
 * `createAuth`'s check, before anything else: throws `AuthConfigError` when
 * the testing entry point or a helper would run in production, or outside
 * production without `allowTestHelpers: true`. Answers whether the flag is
 * set, for `recordTestHelpersAllowed`. `loaded` is the record on
 * `globalThis` but in the tests.
 */
export function assertTestHelpers(
  config: {
    readonly allowTestHelpers?: unknown;
    readonly captcha?: unknown;
    readonly plugins?: unknown;
  },
  loaded: boolean = testHelpersLoaded(),
): boolean {
  assertBoolean('allowTestHelpers', config.allowTestHelpers);

  const allowed = config.allowTestHelpers === true;
  const helpers = helpersIn(config);
  const held = helpers.join(', ');

  if (isProductionEnv()) {
    if (loaded)
      throw new AuthConfigError(
        `createAuth refused to start: ${ENTRY} is loaded in this process and NODE_ENV is production. Its stores, fakes and test helpers never serve real users: remove the import from the production build`,
      );

    if (helpers.length > 0)
      throw new AuthConfigError(
        `createAuth refused to start: the config holds ${held} from ${ENTRY} and NODE_ENV is production`,
      );

    if (allowed)
      throw new AuthConfigError(
        'createAuth refused to start: allowTestHelpers is true and NODE_ENV is production. Set it only in the config your tests build',
      );
  }

  if (!allowed && loaded)
    throw new AuthConfigError(
      `createAuth refused to start: ${ENTRY} is loaded in this process. Pass allowTestHelpers: true in the config your tests build (it is refused when NODE_ENV is production)`,
    );

  if (!allowed && helpers.length > 0)
    throw new AuthConfigError(
      `createAuth refused to start: the config holds ${held} from ${ENTRY}. Pass allowTestHelpers: true in the config your tests build (it is refused when NODE_ENV is production)`,
    );

  return allowed;
}

/** Marks a `createAuth` result made with `allowTestHelpers: true`, off its enumerable keys. */
export function recordTestHelpersAllowed(target: object): void {
  Object.defineProperty(target, TEST_HELPERS_ALLOWED, { value: true, enumerable: false });
}

/** Whether `auth` is a `createAuth` result made with `allowTestHelpers: true`, by any copy of the package. */
export function allowsTestHelpers(auth: unknown): boolean {
  return (
    typeof auth === 'object' &&
    auth !== null &&
    (auth as SymbolKeyed)[TEST_HELPERS_ALLOWED] === true
  );
}

/**
 * A helper's own check when it is made or runs: records the entry point as
 * loaded, and refuses under `NODE_ENV` production.
 */
export function assertHelperRuns(helper: string): void {
  markTestHelpersLoaded();

  if (isProductionEnv())
    throw new AuthConfigError(
      `${helper} refused to run: NODE_ENV is production, and the helpers of ${ENTRY} are for test processes only`,
    );
}

/** `assertHelperRuns`, then refuses an auth made without `allowTestHelpers: true`. */
export function assertAuthAllowsHelpers(auth: unknown, helper: string): void {
  assertHelperRuns(helper);

  if (!allowsTestHelpers(auth))
    throw new AuthConfigError(
      `${helper} needs the auth your tests made with allowTestHelpers: true (this one was made without it)`,
    );
}
