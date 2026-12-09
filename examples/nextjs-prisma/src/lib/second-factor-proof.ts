// Picks whether a typed second-factor code is a six-digit authenticator code
// or a recovery code, stripping all whitespace first as the core does
// (authenticator apps show codes grouped as `123 456`).

const SIX_DIGITS = /^\d{6}$/u;
const WHITESPACE = /\s/gu;

/** Six digits (whitespace ignored) are a TOTP code; anything else is a recovery code. */
export function parseSecondFactorProof(code: string): {
  readonly kind: 'totp' | 'recovery-code';
  readonly code: string;
} {
  return SIX_DIGITS.test(code.replace(WHITESPACE, ''))
    ? { kind: 'totp', code }
    : { kind: 'recovery-code', code };
}
