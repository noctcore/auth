import type { AppAuth } from '../two-factor/auth.ts';
import {
  authErrorFormatter,
  createAuthMiddlewares,
  csrfTokenOutput,
  loginInput,
  loginOutput,
  toTRPCError,
  type AuthContextOf,
} from '@noctcore/auth-trpc';
import { initTRPC } from '@trpc/server';
import { z } from 'zod';

// Spread `cookieHeader` into your context alongside `authContext.fetch` or
// `authContext.node`, so `login` can read the two-factor trusted-device cookie.
export type Context = AuthContextOf<AppAuth> & { readonly cookieHeader: string | null };

const t = initTRPC.context<Context>().create({ errorFormatter: authErrorFormatter });
const { publicProcedure, writesCookies } = createAuthMiddlewares(t);

const secondFactorInput = z.object({
  challenge: z.string().min(1).max(512),
  method: z.enum(['totp', 'recovery-code']),
  code: z.string().min(1).max(64),
  rememberDevice: z.boolean().exactOptional(),
});

export function createTwoFactorRouter(auth: AppAuth) {
  return t.router({
    login: publicProcedure
      .use(writesCookies)
      .input(loginInput)
      .output(loginOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.login({
          ...input,
          deviceToken: ctx.auth.deviceToken,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        if (result.value.kind === 'challenge') {
          const token = auth.twoFactor.readTrustedDeviceToken(ctx.cookieHeader);

          // A remembered device skips the challenge, never the password or a step-up.
          if (token !== null) {
            const passed = await auth.twoFactor.verifyChallenge({
              challenge: result.value.challenge,
              proof: { kind: 'trusted-device', token },
              meta: ctx.auth.meta,
            });

            if (passed.ok) {
              return { kind: 'session' as const, ...ctx.auth.setSession(passed.value.session) };
            }
          }

          return result.value;
        }

        return { kind: 'session' as const, ...ctx.auth.setSession(result.value.session) };
      }),

    secondFactor: publicProcedure
      .use(writesCookies)
      .input(secondFactorInput)
      .output(csrfTokenOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.twoFactor.verifyChallenge({
          challenge: input.challenge,
          proof: { kind: input.method, code: input.code },
          rememberDevice: input.rememberDevice === true,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        // Writes the session, device, CSRF and (when rememberDevice was true)
        // remembered-device cookies together on the one response.
        return ctx.auth.setSession(result.value.session, {
          trustedDevice: result.value.trustedDevice,
        });
      }),
  });
}
