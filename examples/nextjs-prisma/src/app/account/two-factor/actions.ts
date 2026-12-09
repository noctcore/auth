'use server';

import { revalidatePath } from 'next/cache';
import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused, withProof } from '@/lib/proof';
import { ROUTES } from '@/lib/routes';

/** What the authenticator app needs, shown once: the key to type and the URI for the QR code. */
export interface Enrollment {
  readonly secret: string;
  readonly uri: string;
}

/** Recovery codes, shown once: the store keeps only their HMACs. */
export interface RecoveryCodes {
  readonly recoveryCodes: readonly string[];
}

// Step one: a pending key for the authenticator app. The plugin needs a
// fresh password proof first; the prompt asks for it in place.
export const startEnrollment = nextAuth.action(
  async (context, _previous: ActionState<Enrollment>, form: FormData) => {
    const result = await withProof(context, form, (session) =>
      auth.twoFactor.enroll({ session, meta: context.meta }),
    );

    if (!result.ok) return result;

    const { secret, uri } = result.value;

    return { ok: true, value: { secret, uri } } satisfies ActionState<Enrollment>;
  },
);

// #region confirm-enrollment
// Step two: the first code turns it on, signs out every other device,
// renews this session and returns the recovery codes, once.
export const confirmEnrollment = nextAuth.action(
  async ({ signedIn, setSession, meta }, _previous: ActionState<RecoveryCodes>, form: FormData) => {
    const result = await auth.twoFactor.confirmEnrollment({
      session: signedIn.session,
      code: field(form, 'code').trim(),
      revokeOtherSessions: true,
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    const { recoveryCodes, session } = result.value;

    if (session !== null) setSession(session);

    // No revalidatePath: the codes stay on screen until the user says they
    // saved them, and that button refreshes the page.
    return { ok: true, value: { recoveryCodes } } satisfies ActionState<RecoveryCodes>;
  },
);
// #endregion confirm-enrollment

// Replaces every recovery code; the old ones stop working. Needs a fresh
// password and, on top, a code proved in this session (a step-up).
export const regenerateRecoveryCodes = nextAuth.action(
  async (context, _previous: ActionState<RecoveryCodes>, form: FormData) => {
    const result = await withProof(context, form, (session) =>
      auth.twoFactor.regenerateRecoveryCodes({ session, meta: context.meta }),
    );

    if (!result.ok) return result;

    return {
      ok: true,
      value: { recoveryCodes: result.value.recoveryCodes },
    } satisfies ActionState<RecoveryCodes>;
  },
);

// Turning it off needs the step-up too, so a stolen password alone cannot
// remove the second factor. Also cancels an enrollment never confirmed.
export const disableTwoFactor = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await withProof(context, form, (session) =>
      auth.twoFactor.disable({ session, meta: context.meta }),
    );

    if (!result.ok) return result;

    revalidatePath(ROUTES.account);

    return { ok: true, message: 'Two-step sign-in is off. Your password alone signs you in now.' };
  },
);

// Every remembered device asks for a code again on its next sign-in.
export const forgetDevices = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await withProof(context, form, (session) =>
      auth.twoFactor.revokeTrustedDevices({ session, meta: context.meta }),
    );

    if (!result.ok) return result;

    return { ok: true, message: 'Every remembered device will ask for a code again.' };
  },
);
