// `returnToInput`: a return location in a procedure's input, checked by the
// core before the procedure body runs, through a real tRPC router.
import { initTRPC } from '@trpc/server';
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { returnToInput } from '../src';

const t = initTRPC.create();

const router = t.router({
  back: t.procedure
    .input(
      z.object({
        returnTo: returnToInput({
          origin: 'https://app.example',
          allow: ['https://docs.example'],
          fallback: '/account',
        }),
      }),
    )
    .mutation(({ input }) => input.returnTo),
});

const caller = t.createCallerFactory(router)({});

describe('returnToInput', () => {
  it('passes a path on the origin with its query and fragment, and an allowed origin', async () => {
    expect(await caller.back({ returnTo: '/settings?tab=2#keys' })).toBe('/settings?tab=2#keys');

    expect(await caller.back({ returnTo: 'https://docs.example/x' })).toBe(
      'https://docs.example/x',
    );
  });

  it('gives the fallback for an open redirect, never an input error', async () => {
    for (const returnTo of [
      'https://evil.example/',
      '//evil.example',
      '/\\evil.example',
      'javascript:alert(1)',
    ])
      expect(await caller.back({ returnTo }), returnTo).toBe('/account');
  });

  it('gives the fallback for a missing, null or non-string value', async () => {
    expect(await caller.back({})).toBe('/account');
    expect(await caller.back({ returnTo: null })).toBe('/account');
    expect(await caller.back({ returnTo: 42 } as never)).toBe('/account');
  });

  it('refuses bad options when the schema is built', () => {
    expect(() => returnToInput({ origin: 'app.example', fallback: '/' })).toThrow(AuthConfigError);

    expect(() =>
      returnToInput({ origin: 'https://app.example', fallback: 'https://evil.example' }),
    ).toThrow(AuthConfigError);
  });
});
