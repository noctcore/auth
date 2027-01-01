import type { AppAuth } from '../node-server/auth.ts';
import {
  authErrorFormatter,
  createAuthMiddlewares,
  csrfTokenOutput,
  toTRPCError,
  type AuthContextOf,
  type AuthProcedureMeta,
} from '@noctcore/auth-trpc';
import { initTRPC } from '@trpc/server';
import { z } from 'zod';
import { acceptTerms, TERMS_VERSION, type TermsRecords } from './terms.ts';

type Context = AuthContextOf<AppAuth>;

// `.meta<AuthProcedureMeta>()` types the marks.
const t = initTRPC
  .context<Context>()
  .meta<AuthProcedureMeta>()
  .create({ errorFormatter: authErrorFormatter });

const { protectedProcedure, writesCookies } = createAuthMiddlewares(t);

// A session that owes an action calls only the procedures marked for it;
// every other protected procedure answers FORBIDDEN action_required.
export function createActionsRouter(auth: AppAuth, terms: TermsRecords) {
  return t.router({
    // Where the page sends the user: marked for any action.
    pendingActions: protectedProcedure
      .meta({ pendingActions: ['*'] })
      .query(({ ctx }) => ctx.session.pendingActions ?? []),

    changePassword: protectedProcedure
      .meta({ pendingActions: ['change-password'] })
      .use(writesCookies)
      .input(z.object({ currentPassword: z.string(), newPassword: z.string() }))
      .output(csrfTokenOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.changePassword({
          session: ctx.session,
          ...input,
          meta: ctx.auth.meta,
        });

        // `password_unchanged` when the new password is the current one.
        if (!result.ok) throw toTRPCError(result);

        // Every other session ended; this one is re-issued without the action.
        return ctx.auth.setSession(result.value);
      }),

    acceptTerms: protectedProcedure
      .meta({ pendingActions: ['accept-terms'] })
      .input(z.object({ version: z.literal(TERMS_VERSION) }))
      .mutation(async ({ ctx }) => {
        await acceptTerms(auth, terms, ctx.user.id, ctx.auth.meta);

        return { accepted: true };
      }),
  });
}
