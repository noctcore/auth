import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuthConfigError } from '../../src';
import { isProductionEnv, readNodeEnv } from '../../src/shared/node-env';
import {
  allowsTestHelpers,
  assertTestHelpers,
  markTestHelper,
  markTestHelpersLoaded,
  TEST_HELPER,
  TEST_HELPERS_LOADED,
  testHelperName,
  testHelpersLoaded,
} from '../../src/shared/test-helpers';
import { setup } from '../flows/setup';

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('the testing entry point record', () => {
  it('is written once, and cannot be changed after', () => {
    const host = {};

    expect(testHelpersLoaded(host)).toBe(false);

    markTestHelpersLoaded(host);
    markTestHelpersLoaded(host);

    expect(testHelpersLoaded(host)).toBe(true);

    expect(Object.getOwnPropertyDescriptor(host, TEST_HELPERS_LOADED)).toEqual({
      value: true,
      writable: false,
      enumerable: false,
      configurable: false,
    });
  });

  it('throws where the host refuses it, so a record that could not be written never passes for none', () => {
    const frozen = Object.freeze({});

    expect(() => markTestHelpersLoaded(frozen)).toThrow(AuthConfigError);
    expect(() => markTestHelpersLoaded(frozen)).toThrow(/could not record that it is loaded/u);

    const refusing = new Proxy({}, { defineProperty: () => false });

    expect(() => markTestHelpersLoaded(refusing)).toThrow(/could not record/u);
  });
});

describe('the helper mark', () => {
  it('names the helper on an object or a function, enumerable so a spread keeps it', () => {
    const marked = markTestHelper({}, 'testCaptcha');
    const fn = markTestHelper(() => null, 'fn');

    expect(testHelperName(marked)).toBe('testCaptcha');
    expect(testHelperName({ ...marked })).toBe('testCaptcha');
    expect(testHelperName(fn)).toBe('fn');
  });

  it('reads nothing from anything else, a read that throws included', () => {
    const throwing = new Proxy(
      {},
      {
        get: () => {
          throw new Error('trap');
        },
      },
    );

    for (const value of [null, undefined, 'x', 1, {}, { [TEST_HELPER]: 42 }, throwing])
      expect(testHelperName(value)).toBeUndefined();
  });
});

describe('createAuth with the testing entry point', () => {
  it('starts with allowTestHelpers: true outside production, and the helpers accept that auth', () => {
    const { auth } = setup();

    expect(allowsTestHelpers(auth)).toBe(true);
    expect(Object.keys(auth)).not.toContain(String(TEST_HELPER));
  });

  it('accepts nothing but an auth with the record', () => {
    for (const value of [null, undefined, 'auth', {}, () => null])
      expect(allowsTestHelpers(value)).toBe(false);
  });

  it('answers the flag, and reads helpers from the captcha and the plugins only', () => {
    const helper = markTestHelper({ id: 'p' }, 'plugin helper');

    expect(assertTestHelpers({}, false)).toBe(false);
    expect(assertTestHelpers({ allowTestHelpers: false }, false)).toBe(false);
    expect(assertTestHelpers({ allowTestHelpers: true }, false)).toBe(true);
    expect(assertTestHelpers({ allowTestHelpers: true, plugins: [helper] }, true)).toBe(true);
    expect(assertTestHelpers({ plugins: 'not a list' }, false)).toBe(false);

    expect(() => assertTestHelpers({ plugins: [{ id: 'x' }, helper] }, false)).toThrow(
      'createAuth refused to start: the config holds plugin helper from @noctcore/auth/testing. Pass allowTestHelpers: true in the config your tests build (it is refused when NODE_ENV is production)',
    );
  });

  it('under production refuses the record first, then a helper, then the flag alone', () => {
    const helper = markTestHelper({}, 'testCaptcha');

    vi.stubEnv('NODE_ENV', 'production');

    expect(() => assertTestHelpers({ captcha: helper, allowTestHelpers: true }, true)).toThrow(
      /is loaded in this process and NODE_ENV is production/u,
    );

    expect(() => assertTestHelpers({ captcha: helper, allowTestHelpers: true }, false)).toThrow(
      /holds testCaptcha from @noctcore\/auth\/testing and NODE_ENV is production/u,
    );

    expect(() => assertTestHelpers({ allowTestHelpers: true }, false)).toThrow(
      /allowTestHelpers is true and NODE_ENV is production/u,
    );

    expect(assertTestHelpers({}, false)).toBe(false);
  });
});

describe('NODE_ENV', () => {
  it('counts as production in any letter case and with whitespace around it, and nothing else', () => {
    for (const value of ['production', 'PRODUCTION', ' Production\t'])
      expect(isProductionEnv(value)).toBe(true);

    for (const value of [undefined, '', 'prod', 'production-like', 'test', 'development'])
      expect(isProductionEnv(value)).toBe(false);

    vi.stubEnv('NODE_ENV', 'Production');

    expect(readNodeEnv()).toBe('Production');
    expect(isProductionEnv()).toBe(true);
  });
});
