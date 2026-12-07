import { describe, expect, it } from 'vitest';

import { assertExactOrigins } from '../../src/http/csrf';
import { AuthConfigError } from '../../src/shared/errors';

describe('assertExactOrigins, user info', () => {
  it('refuses an entry that carries only a password', () => {
    expect(() => assertExactOrigins(['https://:secret@example.com'], 'allowedOrigins')).toThrow(
      AuthConfigError,
    );
  });

  it('refuses an entry that carries a user name', () => {
    expect(() => assertExactOrigins(['https://user@example.com'], 'allowedOrigins')).toThrow(
      AuthConfigError,
    );
  });

  it('accepts a bare origin and returns a copy', () => {
    const list = ['https://example.com'];
    const out = assertExactOrigins(list, 'allowedOrigins');

    expect(out).toEqual(list);
    expect(out).not.toBe(list);
  });
});
