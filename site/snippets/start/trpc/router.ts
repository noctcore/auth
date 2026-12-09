import {
  acceptedOutput,
  authErrorFormatter,
  createAuthMiddlewares,
  loginInput,
  loginOutput,
  registerInput,
  toTRPCError,
  userOutput,
  type AuthContextOf,
} from '@noctcore/auth-trpc';
import { initTRPC } from '@trpc/server';
import type { AppAuth } from './auth';

// ctx.auth from createAuthContext, typed by your createAuth result.
export type Context = AuthContextOf<AppAuth>;

// The formatter keeps stacks, submitted values and internal messages out of
// the errors tRPC and the adapter raise.
const t = initTRPC.context<Context>().create({ errorFormatter: authErrorFormatter });

// Build every procedure on these: assertProceduresGuarded fails on one that
// uses neither publicProcedure nor protectedProcedure.
const { publicProcedure, protectedProcedure, writesCookies } = createAuthMiddlewares(t);

export function createAppRouter(auth: AppAuth) {
  return t.router({
    // A query the page calls first: it also hands out the CSRF cookie.
    session: publicProcedure.query(async ({ ctx }) => ({ signedIn: (await ctx.auth.user()) !== null })),

    register: publicProcedure
      .input(registerInput)
      .output(acceptedOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.register({ ...input, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        // The same answer for a new address and a taken one.
        return { status: 'accepted' as const };
      }),

    // writesCookies hands the procedure ctx.auth.setSession and signOut.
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
        if (result.value.kind === 'challenge') return result.value;

        return { kind: 'session' as const, ...ctx.auth.setSession(result.value.session) };
      }),

    // The output schema strips everything but id, email and emailVerified.
    me: protectedProcedure.output(userOutput).query(({ ctx }) => ctx.user),
  });
}

export type AppRouter = ReturnType<typeof createAppRouter>;
