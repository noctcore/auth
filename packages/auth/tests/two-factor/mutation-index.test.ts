// Startup checks of the plugin: the stamp the session attribute schema is probed with,
// and when the schema is warned about for dropping it.
import { describe, expect, it } from 'vitest';

import { standingApp } from './setup';

const schema = (parse: (value: unknown) => unknown) =>
  ({ session: { attributes: { parse } } }) as never;

function warnings() {
  const warned: string[] = [];

  return {
    warned,
    logger: { warn: (message: string) => void warned.push(message), error: () => undefined },
  };
}

describe('the session attribute schema probe', () => {
  it('probes with a well-formed stamp: a schema that checks the shape accepts it', () => {
    const shaped = (value: unknown) => {
      const stamp = (value as { twoFactorStanding?: unknown }).twoFactorStanding;

      if (stamp !== undefined && !(typeof stamp === 'string' && /^\d+\.[0-9a-f]{64}$/u.test(stamp)))
        throw new Error('not a stamp');

      return value;
    };

    expect(() => standingApp('at-issue', { required: false }, schema(shaped))).not.toThrow();
  });

  it('does not warn about a schema that keeps the stamp', () => {
    const { warned, logger } = warnings();

    standingApp('at-issue', { required: false }, {
      ...(schema((value) => value) as object),
      logger,
    } as never);

    expect(warned).toEqual([]);
  });

  it('warns about a schema that answers null for the stamp, without throwing', () => {
    const { warned, logger } = warnings();

    const parse = (value: unknown) =>
      (value as object) && 'twoFactorStanding' in (value as object) ? null : {};

    expect(() =>
      standingApp('at-issue', { required: false }, {
        ...(schema(parse) as object),
        logger,
      } as never),
    ).not.toThrow();

    expect(warned.some((w) => w.includes('drops twoFactorStanding'))).toBe(true);
  });
});
