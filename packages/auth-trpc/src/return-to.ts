/**
 * `returnToInput(options)`: a Zod schema for a return location in a
 * procedure's input, checked by the core's `returnToCheck`.
 *
 * A tRPC procedure reads its parameters from the input, not the query
 * string, so the check sits in the schema: the procedure body only ever sees
 * a path on `options.origin`, a URL on an `options.allow` origin, or
 * `options.fallback`. Anything else (another host, `//evil.example`,
 * `javascript:`, a number, an over-long string) becomes the fallback rather
 * than an input error, so the refused value is never echoed back.
 *
 * The options are checked when the schema is built, so a bad origin or
 * fallback fails when the router is loaded, not on a call.
 */
import { returnToCheck, type ReturnToOptions } from '@noctcore/auth';
import { z } from 'zod';

/**
 * A schema whose output is the checked return location. Its input type is
 * `string | null | undefined`; any other value parses to the fallback.
 *
 * ```ts
 * signIn: publicProcedure
 *   .input(z.object({ email, password, returnTo: returnToInput({ origin, fallback: '/account' }) }))
 *   .mutation(({ input }) => ({ redirect: input.returnTo })),
 * ```
 */
export function returnToInput(options: ReturnToOptions) {
  const check = returnToCheck(options);

  return z
    .string()
    .nullish()
    .catch(null)
    .transform((value) => check(value));
}
