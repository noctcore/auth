import { describe, expect, it } from 'vitest';
import { secondFactorMethod } from '../src/client/fresh-auth';

describe('secondFactorMethod', () => {
  it('treats six digits as an authenticator code, with or without inner whitespace', () => {
    expect(secondFactorMethod('123456')).toBe('totp');
    expect(secondFactorMethod('123 456')).toBe('totp');
    expect(secondFactorMethod(' 123\t456 ')).toBe('totp');
  });

  it('treats anything else as a recovery code', () => {
    expect(secondFactorMethod('ABCDE-FGHIJ')).toBe('recovery-code');
    expect(secondFactorMethod('12345')).toBe('recovery-code');
    expect(secondFactorMethod('1234567')).toBe('recovery-code');
  });
});
