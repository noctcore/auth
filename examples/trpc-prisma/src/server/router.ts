// The app's procedures: every auth flow of the browser client, built only on
// the two guarded builders (`assertProceduresGuarded` checks it in
// tests/router.test.ts). Each refusal leaves as its public code through
// `toTRPCError`; the client maps the code to a sentence (src/client/errors.ts).
import {
  acceptedOutput,
  authErrorFormatter,
  changePasswordInput,
  createAuthMiddlewares,
  csrfTokenOutput,
  loginInput,
  loginOutput,
  reauthenticateInput,
  registerInput,
  requestPasswordResetInput,
  resetInspectionOutput,
  resetPasswordInput,
  revokedOutput,
  revokeSessionInput,
  sessionListOutput,
  toTRPCError,
  userOutput,
  verificationRequestOutput,
  verifyEmailCodeInput,
  verifyEmailLinkInput,
  inspectPasswordResetInput,
  type AuthContextOf,
  type AuthProcedureMeta,
} from '@noctcore/auth-trpc';
import { initTRPC } from '@trpc/server';
import { z } from 'zod';
import type { AppAuth } from './auth';

// ctx.auth from createAuthContext, typed by the createAuth result, plus the
// Cookie header so login can read the two-factor trusted-device cookie.
export type Context = AuthContextOf<AppAuth> & { readonly cookieHeader: string | null };

// The formatter keeps stacks, submitted values and internal messages out of
// every error; the meta type lets a procedure say `touch: false`.
const t = initTRPC
  .context<Context>()
  .meta<AuthProcedureMeta>()
  .create({ errorFormatter: authErrorFormatter });

const middleware = createAuthMiddlewares(t);
const { publicProcedure, protectedProcedure, writesCookies } = middleware;
const freshAuth: typeof middleware.freshAuth = (maxAge) => middleware.freshAuth(maxAge);

const rateLimited: typeof middleware.rateLimited = (name, rule) =>
  middleware.rateLimited(name, rule);

const code = z.string().min(1).max(64);

/** What the page needs on every load: who is signed in, and how this server verifies addresses. */
const sessionOutput = z.object({
  user: userOutput.nullable(),
  emailVerification: z.enum(['code', 'link']),
});

const secondFactorInput = z.object({
  challenge: z.string().min(1).max(512),
  method: z.enum(['totp', 'recovery-code']),
  code,
  rememberDevice: z.boolean().exactOptional(),
});

const secondFactorOutput = z.object({
  csrfToken: z.string(),
  // Set only when the challenge was an enrollment; this kit enrolls from the account page.
  recoveryCodes: z.array(z.string()).nullable(),
});

const enrollmentOutput = z.object({ secret: z.string(), uri: z.string(), expiresAt: z.number() });

const confirmEnrollmentOutput = z.object({
  recoveryCodes: z.array(z.string()),
  csrfToken: z.string().exactOptional(),
});

const twoFactorStatusOutput = z.object({
  enabled: z.boolean(),
  recoveryCodesRemaining: z.number(),
});

const resetLinkOutput = resetInspectionOutput.pick({ expiresAt: true, secondFactorRequired: true });

export function createAppRouter(auth: AppAuth, settings: { emailVerification: 'code' | 'link' }) {
  return t.router({
    // #region session-query
    // A query: on first load it hands the page its pre-session and CSRF
    // cookies. The client also calls it on a timer and on focus to notice a
    // session revoked elsewhere, so it does not count as activity: an idle
    // tab still expires.
    session: publicProcedure
      .meta({ touch: false })
      .output(sessionOutput)
      .query(async ({ ctx }) => ({
        user: await ctx.auth.user(),
        emailVerification: settings.emailVerification,
      })),
    // #endregion session-query

    // The same answer for a new address and a taken one.
    register: publicProcedure
      .input(registerInput)
      .output(acceptedOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.register({ ...input, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return { status: 'accepted' as const };
      }),

    // writesCookies hands the procedure ctx.auth.setSession; without it the
    // writers are not on the type. A user with a second factor gets a
    // challenge instead of a session.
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
          const trustedToken = auth.twoFactor.readTrustedDeviceToken(ctx.cookieHeader);

          if (trustedToken !== null) {
            const passed = await auth.twoFactor.verifyChallenge({
              challenge: result.value.challenge,
              proof: { kind: 'trusted-device', token: trustedToken },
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

    // The challenge screen: an authenticator code or a recovery code, with optional device trust.
    secondFactor: publicProcedure
      .use(writesCookies)
      .input(secondFactorInput)
      .output(secondFactorOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.twoFactor.verifyChallenge({
          challenge: input.challenge,
          proof: { kind: input.method, code: input.code },
          rememberDevice: input.rememberDevice === true,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return {
          ...ctx.auth.setSession(result.value.session, {
            trustedDevice: result.value.trustedDevice,
          }),
          recoveryCodes: result.value.recoveryCodes,
        };
      }),

    logout: publicProcedure
      .use(writesCookies)
      .meta({ rateLimit: 'exempt' })
      .output(csrfTokenOutput)
      .mutation(({ ctx }) => ctx.auth.signOut()),

    requestPasswordReset: publicProcedure
      .input(requestPasswordResetInput)
      .output(acceptedOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.requestPasswordReset({ ...input, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return { status: 'accepted' as const };
      }),

    // The reset page checks its link before showing the form, without
    // spending it. A mutation: the token is a secret and never goes in a URL.
    inspectPasswordReset: publicProcedure
      .input(inspectPasswordResetInput)
      .output(resetLinkOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.inspectPasswordReset({ token: input.token, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),

    // Ends every session of the account, this browser's included.
    resetPassword: publicProcedure
      .input(resetPasswordInput)
      .output(acceptedOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.resetPassword({ ...input, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return { status: 'accepted' as const };
      }),

    // A mutation (a POST), called when the user clicks Confirm on the page the
    // mail links to, with the token from its fragment: never on page load, so
    // a mail scanner that fetches the link verifies nothing.
    verifyEmailLink: publicProcedure
      .use(writesCookies)
      .input(verifyEmailLinkInput)
      .output(z.object({ signedIn: z.boolean(), csrfToken: z.string().exactOptional() }))
      .mutation(async ({ ctx, input }) => {
        const result = await auth.verifyEmailLink({
          token: input.token,
          session: ctx.auth.session,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        // Signed in as this account: the session was re-issued. Opened with
        // no session, the address is verified and nobody is signed in.
        const issued = result.value.session;

        return issued ? { signedIn: true, ...ctx.auth.setSession(issued) } : { signedIn: false };
      }),

    // The output schema strips everything but id, email and emailVerified.
    me: protectedProcedure.output(userOutput).query(({ ctx }) => ctx.user),

    // Five mails an hour per account, on top of the core's own door.
    requestEmailVerification: protectedProcedure
      .use(rateLimited('verification-mail', { limit: 5, window: '1h', keyBy: 'user' }))
      .output(verificationRequestOutput)
      .mutation(async ({ ctx }) => {
        const result = await auth.requestEmailVerification({
          session: ctx.session,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),

    verifyEmailCode: protectedProcedure
      .use(writesCookies)
      .input(verifyEmailCodeInput)
      .output(z.object({ csrfToken: z.string().exactOptional() }))
      .mutation(async ({ ctx, input }) => {
        const result = await auth.verifyEmailCode({
          session: ctx.session,
          code: input.code,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        const issued = result.value.session;

        return issued ? ctx.auth.setSession(issued) : {};
      }),

    // Each session is named by its public handle, never its store key.
    sessions: protectedProcedure
      .output(sessionListOutput)
      .query(({ ctx }) => auth.sessions.list(ctx.session)),

    // Signs out one device by the handle the list showed. The core asks for a
    // fresh password proof first.
    revokeSession: protectedProcedure
      .use(freshAuth())
      .input(revokeSessionInput)
      .output(revokedOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.sessions.revoke({
          session: ctx.session,
          handle: input.handle,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        // result.value.sessionId is the store key: it stays on the server.
        return { revoked: result.value.revoked };
      }),

    // "Sign out other devices": ends every other session and rotates this one.
    revokeOtherSessions: protectedProcedure
      .use(freshAuth())
      .use(writesCookies)
      .output(csrfTokenOutput)
      .mutation(async ({ ctx }) => {
        const result = await auth.sessions.revokeOthers({
          session: ctx.session,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return ctx.auth.setSession(result.value);
      }),

    // The prompt behind fresh_auth_required: re-entering the password rotates
    // the session, and setSession writes the new cookie and CSRF token.
    reauthenticate: protectedProcedure
      .use(writesCookies)
      .input(reauthenticateInput)
      .output(csrfTokenOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.reauthenticate({
          session: ctx.session,
          password: input.password,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return ctx.auth.setSession(result.value);
      }),

    // freshAuth refuses a session whose last password proof is older than
    // freshAuthAge; the core then checks the current password and ends every
    // other session.
    changePassword: protectedProcedure
      .use(freshAuth())
      .use(writesCookies)
      .input(changePasswordInput)
      .output(csrfTokenOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.changePassword({
          ...input,
          session: ctx.session,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return ctx.auth.setSession(result.value);
      }),

    twoFactorStatus: protectedProcedure.output(twoFactorStatusOutput).query(async ({ ctx }) => {
      const result = await auth.twoFactor.status(ctx.session);

      if (!result.ok) throw toTRPCError(result);

      return result.value;
    }),

    // Step one: a pending secret for the authenticator app. The plugin needs a
    // fresh password proof too; freshAuth says so before any work is done.
    twoFactorEnroll: protectedProcedure
      .use(freshAuth())
      .use(rateLimited('two-factor-enroll', { limit: 5, window: '15m', keyBy: 'user' }))
      .output(enrollmentOutput)
      .mutation(async ({ ctx }) => {
        const result = await auth.twoFactor.enroll({ session: ctx.session, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),

    // Step two: the first code turns it on, signs out every other device and
    // returns the recovery codes, once.
    twoFactorConfirm: protectedProcedure
      .use(writesCookies)
      .input(z.object({ code }))
      .output(confirmEnrollmentOutput)
      .mutation(async ({ ctx, input }) => {
        const result = await auth.twoFactor.confirmEnrollment({
          session: ctx.session,
          code: input.code,
          revokeOtherSessions: true,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        const { recoveryCodes, session } = result.value;

        return session ? { recoveryCodes, ...ctx.auth.setSession(session) } : { recoveryCodes };
      }),

    // Step-up: a second-factor code proved inside this session. Turning the
    // factor off and new recovery codes need it on top of a fresh password,
    // so a stolen password alone cannot remove the second factor.
    twoFactorStepUp: protectedProcedure
      .input(z.object({ method: z.enum(['totp', 'recovery-code']), code }))
      .output(z.object({ expiresAt: z.number() }))
      .mutation(async ({ ctx, input }) => {
        const result = await auth.twoFactor.stepUp({
          session: ctx.session,
          proof: { kind: input.method, code: input.code },
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),

    // Also cancels an enrollment that was never confirmed (that needs only the fresh password).
    twoFactorDisable: protectedProcedure
      .use(freshAuth())
      .output(z.object({ disabled: z.boolean() }))
      .mutation(async ({ ctx }) => {
        const result = await auth.twoFactor.disable({ session: ctx.session, meta: ctx.auth.meta });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),

    // Replaces every recovery code; the old ones stop working.
    twoFactorRecoveryCodes: protectedProcedure
      .use(freshAuth())
      .output(z.object({ recoveryCodes: z.array(z.string()) }))
      .mutation(async ({ ctx }) => {
        const result = await auth.twoFactor.regenerateRecoveryCodes({
          session: ctx.session,
          meta: ctx.auth.meta,
        });

        if (!result.ok) throw toTRPCError(result);

        return result.value;
      }),
  });
}

export type AppRouter = ReturnType<typeof createAppRouter>;
