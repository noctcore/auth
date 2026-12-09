import { describe, expect, it } from 'vitest';
import { parseSecondFactorProof } from '../src/lib/second-factor-proof';

describe('parseSecondFactorProof', () => {
  it('treats six digits as an authenticator code, with or without inner whitespace', () => {
    expect(parseSecondFactorProof('123456')).toEqual({ kind: 'totp', code: '123456' });
    expect(parseSecondFactorProof('123 456')).toEqual({ kind: 'totp', code: '123 456' });
    expect(parseSecondFactorProof(' 123\t456 ')).toEqual({ kind: 'totp', code: ' 123\t456 ' });
  });

  it('treats anything else as a recovery code', () => {
    expect(parseSecondFactorProof('ABCDE-FGHIJ')).toEqual({
      kind: 'recovery-code',
      code: 'ABCDE-FGHIJ',
    });

    expect(parseSecondFactorProof('12345')).toEqual({ kind: 'recovery-code', code: '12345' });
    expect(parseSecondFactorProof('1234567')).toEqual({ kind: 'recovery-code', code: '1234567' });
  });
});
