import { describe, expect, it } from 'vitest';
import { messageFor } from '../src/lib/messages';

const FALLBACK = 'Something went wrong. Try again in a moment.';

describe('messageFor', () => {
  it('gives a core code and a kit code their sentence', () => {
    expect(messageFor('github_off')).toBe('GitHub sign-in is not set up on this server.');
    expect(messageFor('invalid_credentials')).not.toBe(FALLBACK);
  });

  it('gives an unknown code the fallback', () => {
    expect(messageFor('<script>alert(1)</script>')).toBe(FALLBACK);
  });

  it('never answers with an inherited property, whatever the query carries', () => {
    for (const code of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'])
      expect(messageFor(code)).toBe(FALLBACK);
  });
});
