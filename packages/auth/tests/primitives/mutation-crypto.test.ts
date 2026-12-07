import { describe, expect, it } from 'vitest';

import { findNativeTimingSafeEqual } from '../../src/crypto/hash';
import { toPreviousSecrets, toSecret } from '../../src/crypto/keys';
import { AuthConfigError } from '../../src/shared/errors';

const MIN_SECRET_BYTES = 32;

describe('findNativeTimingSafeEqual', () => {
  it('answers undefined, not a throw, when reading the host throws', () => {
    const host = {
      get process(): never {
        throw new Error('no process here');
      },
    };

    expect(findNativeTimingSafeEqual(host)).toBeUndefined();
  });

  it('answers undefined when getBuiltinModule itself throws', () => {
    const host = {
      process: {
        getBuiltinModule: () => {
          throw new Error('refused');
        },
      },
    };

    expect(findNativeTimingSafeEqual(host)).toBeUndefined();
  });
});

describe('secret length boundary', () => {
  const exact = 'a'.repeat(MIN_SECRET_BYTES);
  const current = toSecret('c'.repeat(MIN_SECRET_BYTES));

  it('accepts a previous secret of exactly the minimum length', () => {
    expect(toPreviousSecrets(exact, current)).toHaveLength(1);
  });

  it('refuses one byte under the minimum', () => {
    expect(() => toPreviousSecrets('a'.repeat(MIN_SECRET_BYTES - 1), current)).toThrow(
      AuthConfigError,
    );
  });
});
