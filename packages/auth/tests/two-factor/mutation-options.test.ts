// Pins the exact refusals and the recovery-code input rules of the two-factor options,
// so a changed message, label or boundary is noticed.
import { describe, expect, it } from 'vitest';

import { AuthConfigError } from '../../src';
import { resolveSettings } from '../../src/plugins/two-factor/options';
import {
  importedRecoveryCodeHashes,
  importedRecoveryCodeInput,
} from '../../src/plugins/two-factor/recovery-codes';
import { MemoryTwoFactorStore } from '../../src/testing';
import { testCipher } from './setup';

const base = () => ({
  store: new MemoryTwoFactorStore(),
  cipher: testCipher().cipher,
  issuer: 'Acme',
});

const enforcement = () => ({ required: true });

const refusal = (extra: Record<string, unknown>): string => {
  let message = '';

  try {
    resolveSettings({ ...base(), ...extra } as never);
  } catch (error) {
    message = error instanceof AuthConfigError ? error.message : `wrong error: ${String(error)}`;
  }

  return message;
};

describe('two-factor options refusals', () => {
  it('refuses required and enforcement together', () => {
    expect(refusal({ required: () => true, enforcement })).toBe(
      'twoFactor: pass either required or enforcement, not both',
    );
  });

  it('names the enrollment window in its refusals', () => {
    expect(refusal({ enrollmentWindow: '0s' })).toBe(
      'twoFactor: enrollmentWindow must be positive and at most 24 hours',
    );

    expect(refusal({ enrollmentWindow: 'soon' })).toBe(
      "twoFactor: enrollmentWindow must be a duration, such as '15m' or a number of seconds",
    );
  });

  it('reads the live standing as no stamp and refuses an unknown one', () => {
    expect(resolveSettings({ ...base(), enforcementStanding: 'live' }).standing).toBeNull();

    expect(
      resolveSettings(base()).required({
        user: { id: 'u1', email: 'ada@example.com', emailVerified: true },
      }),
    ).toBe(false);

    expect(refusal({ enforcementStanding: 'later', enforcement })).toBe(
      "twoFactor: enforcementStanding must be 'live', 'at-issue' or { mode: 'at-issue', version?, maxAge? }",
    );

    expect(
      refusal({
        enforcementStanding: Object.assign(() => undefined, { mode: 'at-issue' }),
        enforcement,
      }),
    ).toBe(
      "twoFactor: enforcementStanding must be 'live', 'at-issue' or { mode: 'at-issue', version?, maxAge? }",
    );
  });

  it('names the standing max age in its refusals', () => {
    expect(
      refusal({ enforcement, enforcementStanding: { mode: 'at-issue', maxAge: 'long' } }),
    ).toBe(
      "twoFactor: enforcementStanding.maxAge must be a duration, such as '15m' or a number of seconds",
    );

    expect(refusal({ enforcement, enforcementStanding: { mode: 'at-issue', maxAge: '31d' } })).toBe(
      'twoFactor: enforcementStanding.maxAge must be positive and at most 30 days',
    );
  });
});

describe('importedRecoveryCodeInput', () => {
  it('accepts a string of 1 to 64 characters only', () => {
    expect(importedRecoveryCodeInput('a')).toBe('a');
    expect(importedRecoveryCodeInput('a'.repeat(64))).toBe('a'.repeat(64));
    expect(importedRecoveryCodeInput('')).toBeNull();
    expect(importedRecoveryCodeInput('a'.repeat(65))).toBeNull();
    expect(importedRecoveryCodeInput(12345)).toBeNull();
    expect(importedRecoveryCodeInput(undefined)).toBeNull();
    expect(importedRecoveryCodeInput({ length: 3 })).toBeNull();
    expect(importedRecoveryCodeInput(['abc'])).toBeNull();
  });
});

describe('importedRecoveryCodeHashes', () => {
  it('refuses a hash that is not a non-empty string', () => {
    expect(() => importedRecoveryCodeHashes([''])).toThrow(AuthConfigError);
    expect(() => importedRecoveryCodeHashes([5 as never])).toThrow(AuthConfigError);
    expect(importedRecoveryCodeHashes(['x'])).toEqual(['imported:x']);
  });
});
