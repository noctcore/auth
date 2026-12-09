'use server';

import { revalidatePath } from 'next/cache';
import type { Duration } from '@noctcore/auth';
import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused, withProof } from '@/lib/proof';
import { ROUTES } from '@/lib/routes';

/** The lifetimes the form offers; the plugin refuses anything past its `maxTtl` anyway. */
const LIFETIMES: Readonly<Record<string, Duration>> = { '7d': '7d', '30d': '30d', '90d': '90d' };

/** The whole key, shown once: only its hash is stored. */
export interface MintedKey {
  readonly name: string;
  readonly token: string;
}

// #region create-key
// A fresh password, and for a user with two-step sign-in a code proved in
// this session, before a key is made: a key outlives the session.
export const createKey = nextAuth.action(
  async (context, _previous: ActionState<MintedKey>, form: FormData) => {
    const name = field(form, 'name').trim();
    const expiresIn = LIFETIMES[field(form, 'expiresIn')] ?? '30d';
    const scopes = form.getAll('scope').filter((scope) => typeof scope === 'string');

    const result = await withProof(context, form, (session) =>
      auth.apiKeys.create({ session, name, scopes, expiresIn, meta: context.meta }),
    );

    if (!result.ok) return result;

    revalidatePath(ROUTES.account);

    // The only time the secret leaves the server: shown once, never stored.
    return {
      ok: true,
      value: { name: result.value.key.name, token: result.value.token },
    } satisfies ActionState<MintedKey>;
  },
);
// #endregion create-key

// The next request with the key is refused.
export const revokeKey = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.apiKeys.revoke({
      session: signedIn.session,
      id: field(form, 'id'),
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    revalidatePath(ROUTES.account);

    return {
      ok: true,
      message: result.value.revoked ? 'Key revoked.' : 'That key was already gone.',
    };
  },
);
